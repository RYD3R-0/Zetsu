"""Reconnaissance against a live target, through the Execution Engine.

The mock `ReconEngine` iterates a fixture registry. It cannot be pointed at a real
host, and pretending otherwise is why the registry classifies a live recon engine as
`NOT_OPERATIONAL` rather than merely inactive. This module is that engine: it
discovers applications and features by *observing real responses*, and persists them
in exactly the shapes the rest of the system already consumes -- assets,
applications, features, relationships, Evidence, and Leads.

Everything it does goes through `ExecutionEngine.execute`. It does not open a socket,
resolve a name, or build a URL that the policy gateway has not authorised. That is
the whole point: a recon engine with its own HTTP client would be a second egress
path, and the architecture permits exactly one.

What "discovery" means here
---------------------------

Reconnaissance is a hypothesis about where an application's surface is, tested by
reading responses:

* the **root document** establishes that the origin serves an application, and its
  title, `Server` header, and detectable framework give the application a name and a
  technology;
* **well-known paths** (a fixed, conservative list) are requested and their status
  recorded; a `200` on `/robots.txt`, `/sitemap.xml`, `/api`, or an OpenAPI document
  is evidence of a feature, not an assumption;
* a **sitemap** is parsed for additional same-origin paths, because a program that
  publishes one has told us where its surface is.

Each observation becomes Evidence. A feature is created only from an observed
response, never from a guess about what a framework usually exposes. The engine does
not crawl indefinitely: the path list is fixed and the depth setting bounds it, so a
single run has a predictable, bounded footprint.

Everything is read-only
-----------------------

`GET` and `HEAD` only. A recon run that issued a state-changing request would be a
recon run that could change the target, which is neither necessary for discovery nor
permitted by the read-only live path.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from research_core.domain import (
    EngagementState,
    OperationClass,
    OperationIntent,
    parse_target_url,
)
from research_core.entities import (
    AgentRole,
    AssetEligibility,
    AssetKind,
    AssetScopeStatus,
    ReconDepth,
)
from research_core.origin_policy import (
    is_state_changing_path,
    is_traversal_path,
)
from research_core.store import EvidenceStore, Store


# A fixed, conservative surface probe. Bounded on purpose: a recon engine that walks
# an unbounded wordlist would generate traffic the program did not authorise and a
# finding rate nobody asked for. Each entry is a path that, if present, tells us
# something specific about the application.
_WELL_KNOWN_PATHS: tuple[tuple[str, str], ...] = (
    ("/robots.txt", "Robots policy"),
    ("/sitemap.xml", "Sitemap"),
    ("/humans.txt", "Humans policy"),
    ("/.well-known/security.txt", "Security contact policy"),
    ("/api", "API root"),
    ("/api/docs", "API documentation"),
    ("/debug", "Debug endpoint"),
    ("/backup.zip", "Backup archive"),
    ("/swagger.json", "OpenAPI document"),
    ("/openapi.json", "OpenAPI document"),
    ("/graphql", "GraphQL endpoint"),
)

_QUICK_PATHS = frozenset({"/robots.txt", "/sitemap.xml", "/api", "/openapi.json"})

# The architecture assigns crawling and source correlation to Standard and deeper
# crawling plus enumeration to Deep (RE06, RW06). The profiles below are the operational
# reading of that decision: Quick is the fixed surface only, Standard adds a bounded
# sitemap pass and a bounded crawl, Deep widens both and adds resolver enumeration.
_DEPTH_BUDGETS: dict[ReconDepth, dict[str, int]] = {
    ReconDepth.QUICK: {
        "sitemap_urls": 0,
        "crawl_pages": 0,
        "crawl_paths": 0,
        "enumerate": 0,
        "bundles": 0,
        "api_paths": 0,
        "api_probes": 0,
        "traffic_requests": 0,
        "browser_pages": 1,
    },
    ReconDepth.STANDARD: {
        "sitemap_urls": 25,
        "crawl_pages": 20,
        "crawl_paths": 60,
        "enumerate": 0,
        "bundles": 6,
        "api_paths": 25,
        "api_probes": 10,
        "traffic_requests": 5,
        "browser_pages": 4,
    },
    ReconDepth.DEEP: {
        "sitemap_urls": 100,
        "crawl_pages": 100,
        "crawl_paths": 250,
        "enumerate": 1,
        "bundles": 10,
        "api_paths": 40,
        "api_probes": 20,
        "traffic_requests": 10,
        "browser_pages": 8,
    },
}

_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_GENERATOR = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)
_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)

_MAX_BODY_CHARS = 200_000



from research_core.js_analysis import analyze_js_bundle
from research_core.technology import summarize_fingerprints



def _wordlist_response_signature(response: dict, path: str) -> tuple[int, str, str]:
    """Fingerprint a response for catch-all/soft-404 calibration.

    The requested path is normalised to ``{path}`` so an error page that echoes the
    path still matches the random-missing-path baseline. Status, media type and a
    bounded body hash are compared; anything distinct is left to normal discovery.
    """
    status = int(response.get("status") or 0)
    body = response.get("body")
    if isinstance(body, bytes):
        text = body[:_MAX_BODY_CHARS].decode("utf-8", errors="replace")
    elif isinstance(body, str):
        text = body[:_MAX_BODY_CHARS]
    else:
        text = ""
    if path:
        text = text.replace(path, "{path}")
    content_type = ""
    headers = response.get("headers")
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == "content-type":
                content_type = str(value).split(";", 1)[0].strip().lower()
                break
    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    return (status, content_type, digest)

# Same-origin links, extracted from markup. Only absolute-path or same-host links are
# returned: a crawl that follows a link to another host leaves the engagement's scope,
# and a recon engine must not do that by following a hyperlink.
_LINK = re.compile(
    r"""<(?:a|link|area|form)\b[^>]*?\b(?:href|action)\s*=\s*["']([^"'#]+)["']""",
    re.IGNORECASE,
)

# How many crawled pages DEEP depth will follow. A crawl with no ceiling is a crawler,
# and this is a bounded recon pass: the ceiling is what keeps the traffic proportional
# to what the program authorised. 40 covers a real application's linked navigation
# (the earlier floor of 25 silently truncated deep crawls past a landing page's
# twenty-fifth link); the DEEP budget's own crawl_pages=100 remains the true ceiling.
_MAX_CRAWL_PAGES = 100

# Linked files that are payload, not surface. Following them spends the program's request
# budget and records non-features as features.
_STATIC_ASSET_SUFFIXES = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico", ".bmp",
        ".css", ".js", ".mjs", ".cjs", ".map", ".webmanifest",
        ".woff", ".woff2", ".ttf", ".otf", ".eot",
        ".mp4", ".webm", ".mov", ".mp3", ".wav", ".ogg",
        ".zip", ".gz", ".tar", ".exe", ".dmg",
    }
)
_MAX_CRAWL_PATHS = 150
_MAX_SITEMAP_URLS = 100
_MAX_SITEMAP_CHILDREN = 5
# Researcher-supplied path wordlists are bounded and filtered. They are read-only
# GET probes through the execution engine, never shell expansion or third-party
# downloads.
_MAX_WORDLIST_PATHS = 250
_WORDLIST_DEPTH_LIMITS = {
    ReconDepth.QUICK: 25,
    ReconDepth.STANDARD: 100,
    ReconDepth.DEEP: _MAX_WORDLIST_PATHS,
}
_MAX_WORDLIST_BYTES = 1_048_576


def load_path_wordlist(source: str | "Path", *, max_paths: int = 500) -> tuple[str, ...]:
    """Read a bounded list of read-only path probes from a local file.

    Blank lines and comments are ignored. Every entry must be a simple absolute
    path beginning with `/`; queries, fragments, credentials and traversal or
    state-changing words are refused rather than silently rewritten. Entries are
    deduplicated in file order.
    """
    from pathlib import Path as _Path
    from research_core.origin_policy import is_state_changing_path, is_traversal_path

    path = _Path(source).expanduser()
    if not path.is_file():
        raise ValueError("wordlist file does not exist or is not a regular file")
    if path.stat().st_size > _MAX_WORDLIST_BYTES:
        raise ValueError("wordlist file exceeds the 1 MiB bound")
    if max_paths <= 0:
        raise ValueError("max_paths must be positive")
    entries: list[str] = []
    seen: set[str] = set()
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if len(line) > 512:
            raise ValueError(f"wordlist line {number} is too long")
        if any(character.isspace() or ord(character) < 0x20 for character in line):
            raise ValueError(f"wordlist line {number} contains whitespace or control characters")
        if not line.startswith("/") or "?" in line or "#" in line or "@" in line:
            raise ValueError(f"wordlist line {number} must be a simple absolute path")
        if is_traversal_path(line) or is_state_changing_path(line):
            continue
        if line in seen:
            continue
        seen.add(line)
        entries.append(line)
        if len(entries) >= max_paths:
            break
    if not entries:
        raise ValueError("wordlist contains no usable read-only paths")
    return tuple(entries)


@dataclass(frozen=True)
class LiveReconResult:
    recon_run_id: str
    depth: ReconDepth
    assets: int
    in_scope_assets: int
    applications: int
    features: int
    endpoints: int
    out_of_scope_origins: tuple[str, ...]
    requests_made: int = 0
    refused: tuple[str, ...] = field(default_factory=tuple)
    limitations: tuple[str, ...] = field(default_factory=tuple)


def _describe_fetch_exception(exc: BaseException) -> str:
    """Turn an exception raised at the permit boundary into an honest reason.

    Imported lazily: `live_transport` composes the engine that calls this module, so a
    module-level import would close the cycle. The distinction matters because a policy
    refusal is a correct decision and a `RuntimeError` is a fault; an operator acts
    differently on each.
    """
    refusal_types: tuple[type[BaseException], ...] = ()
    try:
        from research_core.live_transport import LiveTransportRefused

        refusal_types += (LiveTransportRefused,)
    except Exception:
        pass
    try:
        from research_core.policy_enforcement import PolicyViolation

        refusal_types += (PolicyViolation,)
    except Exception:
        pass
    # Bounded, because this text is persisted in the run's coverage. An exception message
    # can echo a request URL; the cap is not redaction, but it keeps a verbose resolver or
    # socket error from filling the record.
    detail = str(exc)[:200]
    if refusal_types and isinstance(exc, refusal_types):
        return f"refused by policy: {detail}"
    return f"{type(exc).__name__}: {detail}"


def _describe_refusal(status: str, result: object | None) -> str:
    """Turn an execution outcome into something an operator can act on."""
    reason = ""
    for attribute in ("reason", "detail", "refusal", "message"):
        value = getattr(result, attribute, None) if result is not None else None
        if value:
            reason = str(value)
            break
    detail = f": {reason[:160]}" if reason else ""
    if "POLICY" in status:
        return f"refused by policy{detail}"
    if "SCOPE" in status:
        return f"refused by scope{detail}"
    if "APPROVAL" in status:
        return f"requires an approval that does not exist{detail}"
    if "CANCELLED" in status:
        return f"cancelled{detail}"
    if "FAILED" in status:
        return f"transport failed{detail}"
    return f"{status.lower() or 'no result'}{detail}"


class LiveReconEngine:
    """Discover an application's surface by observing real responses."""

    # Told to the orchestrator so its summary can say whether reconnaissance was live.
    # The pipeline is component-generic; the note used to claim "no external network
    # request was made" even when the recon engine had just sent hundreds.
    is_live = True
    # Exposed for callers that report or test the depth profile without reaching into
    # the module namespace.
    _DEPTH_BUDGETS = _DEPTH_BUDGETS

    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        execution_engine: object,
        browser: object | None = None,
        resolver: object | None = None,
        request_headers: tuple[tuple[str, str], ...] = (),
        auth_hosts: tuple[str, ...] = (),
        auth_label: str = "",
        browser_urls: tuple[str, ...] = (),
        wordlist_paths: tuple[str, ...] = (),
    ):
        if not callable(getattr(execution_engine, "execute", None)):
            raise TypeError("execution_engine must expose execute(intent)")
        self.store = store
        self.evidence_store = evidence_store
        self.execution_engine = execution_engine
        # Optional: name resolution for subdomain enumeration. Without it enumeration
        # reports that it could not run rather than inventing names, because a resolver
        # is the only thing that can say whether a name exists.
        self.resolver = resolver
        # Why the most recent fetch produced nothing. Reported in the recon coverage so a
        # refusal is distinguishable from silence.
        self.last_refusal = ""
        # Redirects followed, and redirects refused because their destination is outside
        # scope. Both are reported: the first shows reachability, the second is a scope
        # boundary the researcher needs to know about.
        self.redirects_followed: list[str] = []
        self.redirect_notes: list[str] = []
        # Destinations whose scope could not be decided (malformed, rules unreadable,
        # or no active rules). These are neither in nor out of scope, and must not be
        # reported as either.
        self.scope_unresolved: list[str] = []
        # Optional. A browser observes what the HTML does not: the DOM after scripts
        # run, the console, and client-rendered features. Without one, recon reports
        # only what a server response shows, and says so in its limitations.
        self.browser = browser
        # Optional absolute pages to seed the browser with. A global page budget spent
        # on the first application root never reaches a client-rendered admin surface;
        # a seed names the page that matters. Empty means the application root, which
        # preserves the original behaviour.
        self.browser_urls = tuple(
            str(url).strip() for url in browser_urls if str(url).strip()
        )
        for seed in self.browser_urls:
            try:
                split = urlsplit(seed)
                _ = split.port
                valid = _url_origin(seed) is not None
            except ValueError:
                valid = False
            if (
                not valid
                or split.username
                or split.password
                or split.fragment
                or split.query
                or ";" in split.path
            ):
                raise ValueError(
                    "Browser seed URLs must be absolute http(s) URLs without "
                    "credentials, a query, or a fragment"
                )
        # A researcher-supplied session (Cookie, bearer token, ...) for authenticated
        # reconnaissance. It is attached only to hosts the researcher named: a Cookie is
        # scoped to a domain, and following an in-scope redirect to a different host with
        # the same header would hand that host the credential.
        from research_core.origin_policy import (
            is_state_changing_path,
            is_traversal_path,
        )

        cleaned_wordlist: list[str] = []
        for raw_path in wordlist_paths or ():
            path = str(raw_path or "").strip()
            if not path.startswith("/") or "?" in path or "#" in path:
                raise ValueError("wordlist paths must be simple absolute paths without query")
            if is_traversal_path(path) or is_state_changing_path(path):
                continue
            if path not in cleaned_wordlist:
                cleaned_wordlist.append(path)
        self.wordlist_paths = tuple(cleaned_wordlist[:_MAX_WORDLIST_PATHS])
        self.request_headers = tuple(request_headers)
        normalized_auth_hosts = (
            host.strip().lower().rstrip(".") for host in auth_hosts
        )
        self.auth_hosts = tuple(host for host in normalized_auth_hosts if host)
        self.auth_label = str(auth_label or "").strip()
        # The concrete credential values, never a header name alone. They are scrubbed
        # from every Evidence payload so a target that echoes the session back cannot
        # turn a read-only observation into stored credential material.
        self.session_secret_values = self._collect_session_secret_values()
        if self.request_headers and not self.auth_hosts:
            raise ValueError(
                "Session headers require at least one auth host; a credential must "
                "never be sent to a host the researcher did not name"
            )
        # Per-run mechanism usage, reset at the start of every run and reported as part
        # of the depth profile. RW09: budgets are ceilings, and consumption is visible.
        self._usage: dict[str, int] = {
            "well_known_paths": 0,
            "sitemap_urls": 0,
            "sitemap_documents": 0,
            "crawl_pages": 0,
            "enumerated_hosts": 0,
            "enumeration_candidates": 0,
            "bundles": 0,
            "api_probes": 0,
            "api_endpoints": 0,
            "api_paths_found": 0,
            "traffic_requests": 0,
            "browser_pages": 0,
            "wordlist_paths": 0,
            "wordlist_calibration": 0,
        }
        # Paths already declared by any bundle in this run. Without this, two shells
        # that import the same chunk create duplicate leads and probes.
        self._api_paths: set[str] = set()

    def _session_cookies(self) -> list[dict[str, str]]:
        """The Cookie header as browser cookies, without interpreting or logging it."""
        values = [
            value
            for name, value in self.request_headers
            if str(name).strip().lower() == "cookie"
        ]
        cookies: list[dict[str, str]] = []
        for part in ";".join(values).split(";"):
            name, separator, value = part.strip().partition("=")
            if separator and name.strip():
                cookies.append({"name": name.strip(), "value": value.strip()})
        return cookies

    def _secret_variants(self, value: object) -> tuple[str, ...]:
        """The value plus its decoded and percent-encoded forms."""
        from urllib.parse import quote, unquote

        text = str(value or "").strip().strip("\"'")
        if not text:
            return ()
        return tuple(
            dict.fromkeys(
                variant
                for variant in (text, unquote(text), quote(text, safe=""))
                if len(variant) >= 4
            )
        )

    def _collect_session_secret_values(self) -> tuple[str, ...]:
        """Concrete credential values to scrub from any Evidence payload."""
        values: list[str] = []

        def add(candidate: object) -> None:
            values.extend(self._secret_variants(candidate))

        for name, value in self.request_headers:
            header = str(name).strip().lower()
            if header == "cookie":
                for part in str(value).split(";"):
                    cookie_name, separator, item = part.strip().partition("=")
                    if not separator:
                        continue
                    cookie_name = cookie_name.strip().lower()
                    item = item.strip().strip("\"'")
                    sensitive = any(
                        marker in cookie_name
                        for marker in (
                            "session",
                            "sess",
                            "auth",
                            "token",
                            "jwt",
                            "csrf",
                            "sid",
                        )
                    )
                    # A long value is credential-shaped; a short one is scrubbed only
                    # when its name says it is a session. Otherwise `theme=dark` would
                    # redact every occurrence of "dark" in the evidence.
                    if len(item) >= 16 or (sensitive and len(item) >= 4):
                        add(item)
            elif header in {
                "authorization",
                "proxy-authorization",
                "x-api-key",
                "x-auth-token",
            }:
                item = str(value).strip()
                token = item
                for prefix in ("bearer ", "basic ", "token "):
                    if item.lower().startswith(prefix):
                        token = item[len(prefix):].strip()
                        break
                add(token)
                if item != token:
                    add(item)
        return tuple(dict.fromkeys(values))

    def _scrub_session_secrets(self, text: object) -> str:
        value = str(text or "")
        for secret in self.session_secret_values:
            value = value.replace(secret, "[redacted]")
        return value

    def _browser_seed_for(self, origin: str) -> str:
        """The page to render for this application.

        With no configured seeds the application root is used, preserving the
        original behaviour. With seeds, only an application whose origin matches a
        seed is observed; the global page budget is not spent on unrelated roots.
        """
        if not self.browser_urls:
            return origin.rstrip("/") + "/"
        target = _url_origin(origin)
        if target is None:
            return ""
        for url in self.browser_urls:
            if _url_origin(url) == target:
                return url
        return ""

    def _browser_observe(
        self,
        engagement_id: str,
        run_id: str,
        *,
        url: str,
        adapter: object,
        traffic_limit: int = 0,
        crawl_pages: int = 1,
    ) -> str | None:
        """Capture one rendered observation through a real browser adapter.

        Returns an Evidence id, or None when no browser is configured or the capture
        failed. A capture failure is not a recon failure: the HTTP observations stand
        on their own, and pretending the browser succeeded would be worse than
        recording that it did not.
        """
        if adapter is None:
            return None
        if not callable(getattr(adapter, "execute", None)):
            return None
        try:
            split = urlsplit(url)
        except ValueError:
            return None
        origin = f"{split.scheme}://{split.netloc}"
        # A session is bound to the exact hosts the researcher named. A browser seed
        # on any other origin is observed anonymously rather than handed the cookie.
        cookies = (
            self._session_cookies() if _hostname(url) in self.auth_hosts else []
        )
        operation = "session_page" if cookies else "navigate"
        payload = {
            "url": url,
            "traffic_limit": traffic_limit,
            "crawl_pages": crawl_pages,
        }
        if cookies:
            payload["cookies"] = cookies
        try:
            from research_core.adapters import AdapterCallContext

            result = adapter.execute(
                AdapterCallContext(
                    engagement_id=engagement_id,
                    purpose=f"client-side reconnaissance ({run_id})",
                    authorization_reference="recon",
                ),
                operation=operation,
                payload=payload,
            )
        except Exception:
            # A failed session page is not silently downgraded to an anonymous one: that
            # would label unauthenticated content as observed with the session.
            return None
        data = getattr(result, "data", None)
        if not isinstance(data, dict):
            return None
        browser_secrets = list(self.session_secret_values)
        for cookie in cookies:
            browser_secrets.extend(self._secret_variants(cookie.get("value")))
        for rotated in data.get("rotated_cookie_values") or []:
            browser_secrets.extend(self._secret_variants(rotated))
        browser_secrets = tuple(dict.fromkeys(browser_secrets))

        def scrub(value: object) -> str:
            text = str(value or "")
            for secret in browser_secrets:
                text = text.replace(secret, "[redacted]")
            return text

        self._usage["traffic_requests"] += len(data.get("traffic") or [])
        observed_pages = data.get("pages") or []
        self._usage["browser_pages"] += len(observed_pages) if observed_pages else 1
        if not (data.get("snapshot") or data.get("text") or data.get("pages")):
            return None
        try:
            scrubbed_data = json.loads(
                scrub(json.dumps(data, sort_keys=True, default=str))
            )
        except (TypeError, ValueError, json.JSONDecodeError):
            scrubbed_data = {}
        if not isinstance(scrubbed_data, dict):
            scrubbed_data = {}
        browser_payload = {
            "source": "live-recon-browser",
            "origin": origin,
            "url": scrub(data.get("url", url)),
            "title": scrub(data.get("title", "")),
            "snapshot": scrub(data.get("snapshot", "")),
            "text": scrub(data.get("text", "")),
            "network": scrub(data.get("network", "")),
            "traffic": scrubbed_data.get("traffic") or [],
            "pages": scrubbed_data.get("pages") or [],
            "console": scrub(data.get("console", "")),
            "navigation": scrub(data.get("navigation", "")),
            "parse_error": scrub(data.get("parse_error", "")),
            "authenticated": bool(cookies),
            "security_assumptions": [
                "A browser observed this rendered client surface; client-side "
                "behaviour, authentication and authorization controls have not "
                "been established by the observation."
            ],
        }
        from research_core.browser_research import (
            analyze_browser_observation,
            record_browser_research,
        )

        browser_model = analyze_browser_observation(browser_payload, origin=origin)
        browser_payload["browser_research"] = browser_model
        raw = scrub(
            json.dumps(browser_payload, sort_keys=True, default=str)
        ).encode("utf-8")
        evidence_id, _sha = self.evidence_store.save(
            engagement_id=engagement_id,
            evidence_type="LIVE_RECON_BROWSER",
            raw_bytes=raw,
            metadata={
                "origin": origin,
                "kind": "rendered-observation",
                "authenticated": bool(cookies),
                "browser_model_sha256": str(browser_model.get("model_sha256") or ""),
            },
        )
        record_browser_research(
            self.store,
            self.evidence_store,
            engagement_id,
            browser_model,
            browser_evidence_id=evidence_id,
        )
        self._ingest_browser_traffic(
            engagement_id,
            origin=origin,
            page_url=str(data.get("url") or url),
            traffic=data.get("traffic") or [],
        )
        return evidence_id

    def _ingest_browser_traffic(
        self,
        engagement_id: str,
        *,
        origin: str,
        page_url: str,
        traffic: object,
    ) -> int:
        """Normalise same-origin captured browser traffic into traffic records.

        The browser adapter has already redacted credentials from captured
        headers/bodies; this method scrubs the Engagement's own session secrets
        again and refuses off-origin targets. Only observed facts are stored; no
        request is replayed.
        """
        if not isinstance(traffic, list) or not traffic:
            return 0
        origin_host = (urlsplit(origin).hostname or "").lower()
        if not origin_host:
            return 0
        from research_core.adapters import _redact_header_text

        secrets = tuple(self.session_secret_values)

        def clean_capture(text: object) -> str:
            return _redact_header_text(
                self._scrub_session_secrets(str(text or "")), secrets
            )

        base_url = str(page_url or origin + "/")
        session = self.store.create_browser_session(
            engagement_id,
            label=f"live-recon-browser:{urlsplit(base_url).path or '/'}"[:80],
        )
        stored = 0
        for item in traffic[:25]:
            if not isinstance(item, dict):
                continue
            method = str(item.get("method") or "GET").strip().upper()[:12]
            target_raw = str(item.get("url") or "").strip()
            if not method or not target_raw:
                continue
            target = urljoin(base_url, target_raw)
            parsed = urlsplit(target)
            if parsed.scheme not in {"http", "https"} or (parsed.hostname or "").lower() != origin_host:
                continue
            try:
                status = int(item.get("status") or 0)
            except (TypeError, ValueError):
                status = 0
            safe_target = clean_capture(target)[:2048]
            request = {
                "headers": clean_capture(item.get("request_headers"))[:8000],
                "captured_by": "live-recon-browser",
            }
            raw_response_body = str(item.get("response_body") or "")
            response = {
                "headers": clean_capture(item.get("response_headers"))[:8000],
                # Bodies are deliberately not stored in traffic records; the
                # length is enough for baseline anomaly comparison.
                "content_length": len(raw_response_body),
                "captured_by": "live-recon-browser",
            }
            self.store.add_browser_traffic_event(
                str(session["session_id"]),
                page_url=clean_capture(base_url)[:2048],
                request_method=method,
                request_url=safe_target,
                status=status,
                initiator="browser-navigation",
                request=request,
                response=response,
            )
            stored += 1
        if stored:
            from research_core.traffic_analysis import TrafficAnalysis

            TrafficAnalysis(self.store).analyze(engagement_id)
        return stored

    # -- public ------------------------------------------------------------
    def run(
        self, engagement_id: str, *, depth: ReconDepth = ReconDepth.STANDARD
    ) -> LiveReconResult:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Live recon requires an existing Engagement")
        if (
            engagement.state is not EngagementState.ACTIVE
            or not engagement.policy_approved
        ):
            raise PermissionError(
                "Live recon requires an active, approved Engagement"
            )
        rules = self.store.get_active_scope_rules(engagement_id)
        if not rules:
            # Without a rule there is no origin to start from, and inventing one
            # would be reconnaissance of a host nobody authorized.
            raise PermissionError(
                "Live recon requires at least one active scope rule to seed discovery"
            )

        recon_run = self.store.create_recon_run(
            engagement_id, depth=depth.value
        )
        run_id = str(recon_run["recon_run_id"])

        try:
            return self._run_body(
                engagement_id, depth=depth, run_id=run_id, rules=rules
            )
        except BaseException as exc:
            # A run that dies mid-flight must not leave a RUNNING row and unattributed
            # assets behind. It is recorded as FAILED with the cause and no counts: the
            # run did not produce a total, and inventing one would be worse than the gap.
            self.store.fail_recon_run(
                run_id,
                coverage={
                    "depth": depth.value,
                    "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                    "partial": True,
                    "limitations": [
                        "The run did not complete. Counts are absent, not zero."
                    ],
                },
            )
            raise

    def _run_body(
        self,
        engagement_id: str,
        *,
        depth: ReconDepth,
        run_id: str,
        rules: list,
    ) -> LiveReconResult:
        # Counts are cumulative for the Engagement, so a second run would otherwise
        # report the first run's discoveries as its own. Snapshotting here lets the run
        # say what it added, which is the only reading that can be verified. It is taken
        # before enumeration so names found below count as this run's work.
        self._usage = {
            "well_known_paths": 0,
            "sitemap_urls": 0,
            "sitemap_documents": 0,
            "crawl_pages": 0,
            "enumerated_hosts": 0,
            "enumeration_candidates": 0,
            "bundles": 0,
            "api_probes": 0,
            "api_endpoints": 0,
            "api_paths_found": 0,
            "traffic_requests": 0,
            "browser_pages": 0,
            "wordlist_paths": 0,
            "wordlist_calibration": 0,
        }
        self._api_paths = set()
        self._wordlist_suppressed = 0
        baseline = self._count(engagement_id)
        requests_made = 0
        refused: list[str] = []

        # Subdomain enumeration runs at DEEP depth and only for a wildcard rule. It is
        # the one discovery mechanism that resolves names the engagement did not name
        # itself, so it is gated twice: by depth and by the rule's own shape.
        #
        # It runs *before* the discovery loop, and its results join the seeds. Measured
        # against a real program: enumeration resolved four in-scope hosts, recorded them
        # as assets, and then never requested any of them -- and the next run would not
        # either, because seeds come from the scope rules and a wildcard seeds only its
        # base domain. The assets looked discovered and had no surface behind them.
        budget = _DEPTH_BUDGETS[depth]
        enumerated: list[str] = []
        if budget["enumerate"]:
            found, skipped_hosts, enumeration_limits = self._enumerate_subdomains(
                engagement_id, run_id, rules=rules
            )
            from research_core.entities import AssetEligibility, AssetKind, AssetScopeStatus

            # The reviewed program policy can exclude a name the wildcard scope rule
            # covers (`*.example.com` in scope, `admin.example.com` excluded). Recording
            # every resolved name as IN_SCOPE would then state an authorisation the policy
            # does not grant. An asset is marked in scope only when both the rule and the
            # policy allow it; the policy's own refusal is the reason in the report.
            from research_core.program_policy import ProgramPolicyIngestor

            policy = ProgramPolicyIngestor(self.store)
            has_policy = policy.active_policy(engagement_id) is not None
            for host in found:
                permitted = True
                refusal = ""
                if has_policy:
                    permitted, refusal = policy.permits(
                        engagement_id, host=host, method="GET", path="/"
                    )
                self.store.add_asset(
                    engagement_id,
                    origin=f"https://{host}",
                    kind=AssetKind.WEB_APP.value,
                    scope_status=(
                        AssetScopeStatus.IN_SCOPE.value
                        if permitted
                        else AssetScopeStatus.OUT_OF_SCOPE.value
                    ),
                    eligibility=(
                        AssetEligibility.ELIGIBLE.value
                        if permitted
                        else AssetEligibility.NOT_ELIGIBLE.value
                    ),
                    source_reference=(
                        f"dns-enumeration:{run_id}; "
                        + (
                            "policy=permitted"
                            if permitted
                            else f"policy=excluded: {refusal}"
                        )
                    ),
                )
                if permitted:
                    enumerated.append(host)
                else:
                    refused.append(f"{host}: resolved but excluded by policy ({refusal})")
            self._usage["enumerated_hosts"] += len(found)
            refused.extend(skipped_hosts)
            extra_limitations = enumeration_limits
        else:
            extra_limitations = [
                "Subdomain enumeration runs only at DEEP depth."
            ]

        seeds = list(self._seed_origins(rules))
        for host in enumerated:
            origin = f"https://{host}"
            if origin not in seeds:
                seeds.append(origin)

        for origin in seeds:
            try:
                made, blocked = self._discover_origin(
                    engagement_id,
                    run_id,
                    origin=origin,
                    depth=depth,
                    rules=rules,
                )
            except _OriginUnavailable as exc:
                refused.append(str(exc))
                requests_made += int(getattr(exc, "requests_made", 0) or 0)
                continue
            requests_made += made
            refused.extend(blocked)

        counts = self._count(engagement_id)
        raw_change = {
            key: counts[key] - baseline.get(key, 0)
            for key in (
                "assets",
                "in_scope_assets",
                "applications",
                "features",
                "endpoints",
                "endpoint_observations",
            )
        }
        # A count can legitimately fall: an asset re-evaluated from in-scope to excluded
        # subtracts one. "Discovered this run" cannot be negative, so it is clamped, and
        # the negative net change is reported separately rather than hidden.
        discovered = {key: max(0, value) for key, value in raw_change.items()}
        regressions = {key: value for key, value in raw_change.items() if value < 0}
        sources = ["well-known paths", "redirect following"]
        if budget["sitemap_urls"]:
            sources.append("published sitemap")
        if budget["crawl_pages"]:
            sources.append("application links")
        if budget["enumerate"]:
            sources.append("resolver enumeration")
        if budget["bundles"]:
            sources.append("application bundles")
        if self.wordlist_paths:
            sources.append("researcher path wordlist")
        if self.browser:
            sources.append("browser observation")
        recommendation = None
        if depth is ReconDepth.QUICK and (
            discovered["assets"] or discovered["features"]
        ):
            recommendation = {
                "recommended": "STANDARD",
                "reason": (
                    "Quick discovered new surface; Standard adds a bounded sitemap "
                    "pass and a same-origin crawl."
                ),
            }
        elif depth is ReconDepth.STANDARD and (
            self._usage["crawl_pages"] >= budget["crawl_pages"]
            or self._usage["sitemap_urls"] >= budget["sitemap_urls"]
        ):
            recommendation = {
                "recommended": "DEEP",
                "reason": (
                    "Standard exhausted a discovery budget; Deep widens the crawl and "
                    "adds resolver enumeration under wildcard scope."
                ),
            }
        coverage = {
            "coverage_schema_version": 3,
            "depth_recommendation": recommendation,
            "depth": depth.value,
            "authentication": {
                "mode": (
                    "researcher-supplied-session"
                    if self.request_headers
                    else "anonymous"
                ),
                "label": self.auth_label,
                "header_names": sorted(
                    {name.strip().lower() for name, _ in self.request_headers}
                ),
                "hosts": list(self.auth_hosts),
            },
            "depth_profile": {
                "depth": depth.value,
                "budgets": {
                    "well_known_paths": (
                        len(_QUICK_PATHS)
                        if depth is ReconDepth.QUICK
                        else len(_WELL_KNOWN_PATHS)
                    ),
                    "sitemap_urls": budget["sitemap_urls"],
                    "sitemap_documents": (
                        1 + _MAX_SITEMAP_CHILDREN if budget["sitemap_urls"] else 0
                    ),
                    "crawl_pages": budget["crawl_pages"],
                    "crawl_paths": budget["crawl_paths"],
                    "bundles": budget["bundles"],
                    "traffic_requests": budget["traffic_requests"],
                    "browser_pages": budget["browser_pages"],
                    "api_probes": budget["api_probes"],
                    "wordlist_paths": min(
                        len(self.wordlist_paths), _WORDLIST_DEPTH_LIMITS[depth]
                    ),
                    "enumeration_candidates": (
                        len(self._SUBDOMAIN_LABELS)
                        * len(
                            [
                                rule
                                for rule in rules
                                if str(getattr(rule, "host_pattern", "") or "").startswith(
                                    "*."
                                )
                            ]
                        )
                        if budget["enumerate"]
                        else 0
                    ),
                },
                "usage": dict(self._usage),
                "sources": sources,
            },
            "assets": counts["assets"],
            "in_scope_assets": counts["in_scope_assets"],
            "applications": counts["applications"],
            "features": counts["features"],
            "endpoints": counts["endpoints"],
            "endpoint_observations": counts["endpoint_observations"],
            "out_of_scope_origins": counts["out_of_scope_origins"],
            "discovered_this_run": discovered,
            "net_negative_change": regressions,
            "requests_made": requests_made,
            "refused": refused,
            "browser_used": bool(self.browser),
            "subdomains_enumerated": enumerated,
            "redirects_followed": self.redirects_followed[:50],
            "redirect_notes": self.redirect_notes[:50],
            "scope_unresolved": self.scope_unresolved[:50],
            "limitations": [
                "Read-only discovery: GET and HEAD only.",
                "Counts are cumulative for the Engagement; `discovered_this_run` states "
                "what this run added.",
                "Each feature records the endpoint it was observed at "
                "(`endpoint_observations`); canonical endpoint templates are derived "
                "later, so `endpoints` counts templates and is normally zero after a "
                "reconnaissance run.",
                "Quick probes the fixed well-known path list. Standard adds a bounded "
                "published-sitemap pass, a bounded same-origin crawl and a bounded "
                "researcher-supplied path wordlist when provided. Deep widens all three "
                "and adds resolver enumeration under wildcard scope. There is no "
                "unbounded request-level brute force and no third-party enumeration source.",
                (
                    "A configured browser adapter crawls a bounded number of same-origin "
                    "rendered pages (Quick 1, Standard 4, Deep 8) and captures redacted "
                    "per-request traffic for a bounded count. Without an adapter, "
                    "client-rendered surfaces are not observed at all."
                ),
                "Authenticated requests use the researcher-supplied session, bound to the "
                "hosts they named; no credential is stored in Evidence.",
                "Browser traffic records method, URL, status, redacted headers and a "
                "capped response body for a bounded number of requests; request bodies "
                "are not read.",
                "SPA bundles are read for declared API paths, but the bundle body is not "
                "stored. Extracted paths are leads; only an observed response is a feature.",
                *(
                    [
                        "Wordlist probes matching a random missing-path calibration "
                        "response (soft-404/catch-all) were discarded rather than "
                        "recorded as features."
                    ]
                    if getattr(self, "_wordlist_suppressed", 0)
                    else []
                ),
                *extra_limitations,
            ],
        }
        # Recon is a phase, not a destination: what it observed is what the research loop
        # consumes, and that loop refuses to start without a persisted handoff. Measured:
        # a campaign loop on a fully-reconnoitred live engagement stopped with
        # HANDOFF_NOT_READY, because `live recon` never built one -- the bridge existed but
        # only the mock orchestrator called it.
        handoff_id = ""
        try:
            from research_core.handoff import ReconHandoffService

            handoff = ReconHandoffService(self.store, self.evidence_store)
            handoff_id = str(handoff.build(engagement_id).get("handoff_id") or "")
            coverage["handoff_id"] = handoff_id
        except Exception as exc:  # noqa: BLE001 - recon must not fail on the bridge
            # A handoff that cannot be built is reported, not hidden: the research phase
            # will refuse to start, and the operator needs to know why before wondering
            # why nothing happened next.
            coverage["handoff_error"] = f"{type(exc).__name__}: {exc}"
        self.store.complete_recon_run(run_id, coverage=coverage)
        return LiveReconResult(
            recon_run_id=run_id,
            depth=depth,
            assets=counts["assets"],
            in_scope_assets=counts["in_scope_assets"],
            applications=counts["applications"],
            features=counts["features"],
            endpoints=counts["endpoints"],
            out_of_scope_origins=tuple(counts["out_of_scope_origins"]),
            requests_made=requests_made,
            refused=tuple(refused),
            limitations=tuple(coverage["limitations"]),
        )

    # -- seeding -----------------------------------------------------------
    @staticmethod
    def _seed_origins(rules: list) -> tuple[str, ...]:
        """Origins to start from, taken from the Engagement's own scope rules.

        A rule's stored value is the canonical origin it was created from, so this
        does not need to invent a URL. A wildcard rule yields the base domain it names.
        Names discovered *under* that wildcard are enumerated separately at DEEP depth and
        appended to these seeds by the caller; this function deliberately reports only what
        the rules themselves authorise.
        """
        origins: list[str] = []
        for rule in rules:
            # `ScopeRule` stores the pieces, not a URL string: `scheme`, `host`,
            # `port`, and an optional wildcard `host_pattern` or `cidr`. Rebuilding
            # from those is the only way to seed a host the rule actually covers;
            # inventing a value attribute produced zero seeds and a silent no-op
            # recon run.
            scheme = str(getattr(rule, "scheme", "") or "").strip()
            host = str(getattr(rule, "host", "") or "").strip()
            if not host:
                # A wildcard or CIDR rule does not name one host. A wildcard's
                # base domain is a reasonable seed; a CIDR is not an application
                # origin, so it is skipped rather than guessed at.
                pattern = str(getattr(rule, "host_pattern", "") or "").strip()
                if pattern.startswith("*."):
                    host = pattern[2:]
                else:
                    continue
            if not scheme:
                scheme = "https"
            if bool(getattr(rule, "excluded", False)):
                continue
            candidate = f"{scheme}://{host}"
            port = getattr(rule, "port", None)
            default_port = 443 if scheme == "https" else 80
            if port is not None and int(port) != default_port:
                candidate = f"{candidate}:{int(port)}"
            try:
                parsed = parse_target_url(candidate)
            except ValueError:
                continue
            origin = f"{parsed.scheme}://{parsed.host}"
            # A default port is not part of an origin's identity. Keeping `:443` here
            # made seeds disagree with redirect targets and enumerated hosts, which are
            # written without it, so the same host could be recorded twice.
            default_port = 443 if parsed.scheme == "https" else 80
            if parsed.port is not None and int(parsed.port) != default_port:
                origin = f"{origin}:{parsed.port}"
            if origin not in origins:
                origins.append(origin)
        return tuple(origins)

    # -- discovery ---------------------------------------------------------
    def _discover_origin(
        self,
        engagement_id: str,
        run_id: str,
        *,
        origin: str,
        depth: ReconDepth,
        rules: list,
    ) -> tuple[int, list[str]]:
        requests_made = 0
        refused: list[str] = []
        budget = _DEPTH_BUDGETS[depth]

        root = self._fetch(engagement_id, run_id, origin + "/")
        requests_made += 1
        if root is None:
            reason = self.last_refusal or "no readable response"
            raise _OriginUnavailable(
                f"{origin}: {reason}; the origin was not discovered",
                requests_made=requests_made,
            )
        parsed_root = parse_target_url(origin)
        from research_core.policy import classify_scope_status

        scope_status = AssetScopeStatus(
            classify_scope_status(rules, parsed_root).value
        )
        in_scope = scope_status is AssetScopeStatus.IN_SCOPE
        matching_rules = [rule for rule in rules if rule.matches(parsed_root)]
        if scope_status is AssetScopeStatus.SCOPE_UNRESOLVED:
            self.scope_unresolved.append(
                f"{origin}/: scope could not be resolved; "
                "recorded as SCOPE_UNRESOLVED and not eligible for testing"
            )
        # RA02: retain the provenance *and* the explanation for each scope decision.
        # "live recon observation" alone says where the asset came from, not why it was
        # classified as it was. An empty rule set is SCOPE_UNRESOLVED, not a decision
        # that the asset is out of scope. Cite the rule that actually decided the
        # outcome: an exclusion for OUT_OF_SCOPE, an inclusion for IN_SCOPE.
        if matching_rules:
            if scope_status is AssetScopeStatus.OUT_OF_SCOPE:
                cited = next(
                    (rule for rule in matching_rules if rule.excluded),
                    matching_rules[0],
                )
            else:
                cited = next(
                    (rule for rule in matching_rules if not rule.excluded),
                    matching_rules[0],
                )
            scope_explanation = (
                f"scope_rule={_describe_rule(cited)}; "
                f"scope_status={scope_status.value}"
            )
        elif scope_status is AssetScopeStatus.SCOPE_UNRESOLVED:
            scope_explanation = (
                f"no active scope rules; scope_status={scope_status.value}"
            )
        else:
            scope_explanation = (
                f"no matching scope rule; scope_status={scope_status.value}"
            )
        asset = self.store.add_asset(
            engagement_id,
            origin=origin,
            kind=AssetKind.WEB_APP.value,
            scope_status=scope_status.value,
            eligibility=(
                AssetEligibility.ELIGIBLE.value
                if in_scope
                else AssetEligibility.NOT_ELIGIBLE.value
            ),
            source_reference=f"live recon observation; {scope_explanation}",
        )
        if not in_scope:
            return requests_made, refused

        root_final = str(root.get("final_url") or origin + "/")
        if _hostname(root_final) != _hostname(origin):
            # The asset exists and answers with a redirect. Its surface belongs to the
            # host that answered; that host has its own seed and its own application.
            self.redirect_notes.append(
                f"{origin}/: served a redirect to {root_final}; its surface is recorded "
                "under that asset"
            )
            return requests_made, refused

        name, technology = self._describe(root, origin=origin)
        evidence_id = self._save_observation(
            engagement_id,
            origin=origin,
            url=origin + "/",
            label="application root",
            response=root,
            extra={"name": name, "technology": technology},
        )
        application = self.store.add_application(
            engagement_id,
            asset_id=str(asset["asset_id"]),
            name=name,
            technology=technology,
            evidence_id=evidence_id,
        )
        application_id = str(application["application_id"])
        self.store.add_relationship(
            engagement_id,
            source_type="asset",
            source_id=str(asset["asset_id"]),
            target_type="application",
            target_id=application_id,
            relationship_type="HOSTS",
            provenance=f"live_recon_run:{run_id}",
            confidence="HIGH",
        )

        root_feature = self._discover_feature(
            engagement_id,
            run_id,
            application_id=application_id,
            origin=origin,
            path="/",
            label="Application entry point",
            response=root,
            requests_made=1,
        )
        features = 1 if root_feature else 0
        endpoints = 1 if root_feature else 0

        # The application's own bundle is where an SPA declares its API routes. Bounded,
        # and the body is not stored (bundles can embed keys).
        bundle_requests, _bundle_paths = self._discover_bundles(
            engagement_id,
            run_id,
            origin=origin,
            application_id=application_id,
            root=root,
            budget=budget,
        )
        requests_made += bundle_requests

        # A browser sees what the HTML does not. When one is configured, the
        # rendered observation is captured as its own Evidence and recorded as a
        # feature, so a client-rendered surface reaches hypothesis planning instead
        # of being invisible to it.
        browser_evidence = None
        browser_remaining = max(
            0, budget["browser_pages"] - self._usage["browser_pages"]
        )
        browser_seed = self._browser_seed_for(origin)
        if self.browser is not None and browser_remaining > 0 and browser_seed:
            browser_evidence = self._browser_observe(
                engagement_id,
                run_id,
                url=browser_seed,
                adapter=self.browser,
                traffic_limit=max(
                    0,
                    budget["traffic_requests"] - self._usage["traffic_requests"],
                ),
                crawl_pages=browser_remaining,
            )
        if browser_evidence:
            rendered = self.store.add_feature(
                engagement_id,
                application_id=application_id,
                name="Client-rendered observation",
                description=(
                    "Observed through a real browser after the page's own scripts "
                    f"ran at {browser_seed}. Client-side behaviour has not been "
                    "tested for vulnerabilities."
                ),
                evidence_id=browser_evidence,
            )
            self.store.add_relationship(
                engagement_id,
                source_type="application",
                source_id=application_id,
                target_type="feature",
                target_id=str(rendered["feature_id"]),
                relationship_type="EXPOSES",
                provenance=f"live_recon_run:{run_id}",
                confidence="HIGH",
            )
            features += 1
            endpoints += 1

        paths = (
            tuple(path for path, _ in _WELL_KNOWN_PATHS)
            if depth is not ReconDepth.QUICK
            else tuple(_QUICK_PATHS)
        )
        self._usage["well_known_paths"] += len(paths)
        discovered_paths: list[str] = []
        for path in paths:
            response = self._fetch(engagement_id, run_id, origin + path)
            requests_made += 1
            if response is None:
                continue
            status = int(response.get("status") or 0)
            if status < 200 or status >= 300:
                # A 401/403 is *interesting* -- it proves the surface exists but is
                # gated -- so it is recorded as a feature with no body assertion.
                if status not in {401, 403, 405}:
                    continue
            label = dict(_WELL_KNOWN_PATHS).get(path, path)
            if self._discover_feature(
                engagement_id,
                run_id,
                application_id=application_id,
                origin=origin,
                path=path,
                label=label,
                response=response,
                requests_made=1,
            ):
                features += 1
                endpoints += 1
                discovered_paths.append(path)

        # Optional researcher-supplied path wordlist. Read-only GET probes only,
        # filtered for traversal and state-changing names, bounded by depth and
        # recorded as ordinary observations/features — never auto-findings.
        well_known_probed = set(paths)
        wordlist_limit = min(
            len(self.wordlist_paths), _WORDLIST_DEPTH_LIMITS[depth]
        )
        calibration_signature: tuple[int, str, str] | None = None
        if wordlist_limit > 0:
            calibration_path = f"/__zetsu_missing_{secrets.token_hex(8)}__"
            calibration_response = self._fetch(
                engagement_id, run_id, origin + calibration_path
            )
            requests_made += 1
            self._usage["wordlist_calibration"] += 1
            if calibration_response is not None:
                calibration_signature = _wordlist_response_signature(
                    calibration_response, calibration_path
                )
        for path in self.wordlist_paths:
            if self._usage["wordlist_paths"] >= wordlist_limit:
                break
            if path in well_known_probed or path in discovered_paths:
                continue
            response = self._fetch(engagement_id, run_id, origin + path)
            requests_made += 1
            self._usage["wordlist_paths"] += 1
            if response is None:
                continue
            status = int(response.get("status") or 0)
            if status < 200 or status >= 300:
                if status not in {401, 403, 405}:
                    continue
            if (
                calibration_signature is not None
                and _wordlist_response_signature(response, path)
                == calibration_signature
            ):
                self._wordlist_suppressed += 1
                continue
            if self._discover_feature(
                engagement_id,
                run_id,
                application_id=application_id,
                origin=origin,
                path=path,
                label=f"Wordlist path: {path}",
                response=response,
                requests_made=1,
            ):
                features += 1
                endpoints += 1
                discovered_paths.append(path)

        sitemap_remaining = max(
            0, budget["sitemap_urls"] - self._usage["sitemap_urls"]
        )
        if sitemap_remaining:
            # Parse the *sitemap's* body. Passing the root document here looked for
            # <urlset> in the landing page and silently found nothing, so deep depth
            # behaved exactly like standard depth.
            sitemap_response = self._fetch(engagement_id, run_id, origin + "/sitemap.xml")
            requests_made += 1
            documents = [sitemap_response] if sitemap_response else []
            # A sitemap index is the normal shape on a large site. Parsing only <urlset>
            # made every such target look as if it published no sitemap.
            for child_url in self._sitemap_index_locations(sitemap_response or {}):
                if len(documents) > _MAX_SITEMAP_CHILDREN:
                    break
                if not self._url_is_in_scope(engagement_id, child_url):
                    continue
                child = self._fetch(engagement_id, run_id, child_url)
                requests_made += 1
                self._usage["sitemap_documents"] += 1
                if child is not None:
                    documents.append(child)
            sitemap_cap = min(_MAX_SITEMAP_URLS, sitemap_remaining)
            extracted = []
            for document in documents:
                for path in self._sitemap_paths(document):
                    if path not in extracted:
                        extracted.append(path)
            for path in extracted:
                if path in discovered_paths or path == "/":
                    continue
                if self._usage["sitemap_urls"] >= sitemap_cap:
                    break
                response = self._fetch(engagement_id, run_id, origin + path)
                requests_made += 1
                self._usage["sitemap_urls"] += 1
                if response is None:
                    continue
                if self._discover_feature(
                    engagement_id,
                    run_id,
                    application_id=application_id,
                    origin=origin,
                    path=path,
                    label=f"Discovered from sitemap: {path}",
                    response=response,
                    requests_made=1,
                ):
                    features += 1
                    endpoints += 1
                    discovered_paths.append(path)
                bundle_requests, _bundle_paths = self._discover_bundles(
                    engagement_id,
                    run_id,
                    origin=origin,
                    application_id=application_id,
                    root=response,
                    budget=budget,
                )
                requests_made += bundle_requests

        # Follow the application's own links. This is the one discovery mechanism that
        # finds a surface nobody enumerated in advance, and it is why DEEP depth exists.
        crawl_remaining = max(
            0, budget["crawl_pages"] - self._usage["crawl_pages"]
        )
        paths_remaining = max(
            0, budget["crawl_paths"] - self._usage["crawl_pages"]
        )
        crawled_requests, crawled_features, crawled_endpoints, crawled_paths = self._crawl(
            engagement_id,
            run_id,
            application_id=application_id,
            origin=origin,
            root_response=root,
            max_pages=crawl_remaining,
            max_paths=paths_remaining,
            budget=budget,
        )
        requests_made += crawled_requests
        features += crawled_features
        endpoints += crawled_endpoints
        discovered_paths.extend(crawled_paths)

        return requests_made, refused

    _SCRIPT_SRC = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
    _API_STRING = re.compile(
        r"""["'`](/(?:api|graphql)[A-Za-z0-9_./%?=&{}-]*)["'`]"""
    )

    def _discover_bundles(
        self,
        engagement_id: str,
        run_id: str,
        *,
        origin: str,
        application_id: str,
        root: dict,
        budget: dict,
    ) -> tuple[int, list[str]]:
        """Read the application's own script bundles for declared API paths.

        The admin application is an SPA: its server HTML is identical signed in or out, and
        its API routes exist only in the bundle. The bundle body is NOT stored -- bundles
        routinely embed keys -- only its URL, hash, size, and the extracted paths. A path is
        a lead, not a finding; a probe becomes a feature only when a response is observed.
        """
        bundle_remaining = max(0, budget["bundles"] - self._usage["bundles"])
        if not bundle_remaining:
            return 0, []
        body = root.get("body")
        if isinstance(body, bytes):
            body = body.decode("utf-8", errors="replace")
        if not isinstance(body, str):
            return 0, []
        base_url = str(root.get("final_url") or origin + "/")
        urls: list[str] = []
        for src in self._SCRIPT_SRC.findall(body):
            absolute = urljoin(base_url, src.strip())
            if not absolute.lower().startswith(("http://", "https://")):
                continue
            if not self._url_is_in_scope(engagement_id, absolute):
                continue
            if absolute not in urls:
                urls.append(absolute)
        urls = urls[:bundle_remaining]

        import hashlib

        discovered: list[str] = []
        websocket_candidates: list[str] = []
        path_budget = max(
            0, budget["api_paths"] - self._usage["api_paths_found"]
        )
        requests_made = 0
        for url in urls:
            response = self._fetch(engagement_id, run_id, url)
            requests_made += 1
            if response is None:
                continue
            if int(response.get("status") or 0) != 200:
                continue
            js = response.get("body")
            if isinstance(js, bytes):
                js = js.decode("utf-8", errors="replace")
            if not isinstance(js, str) or not js:
                continue
            self._usage["bundles"] += 1
            analysis = analyze_js_bundle(js, base_url=url)
            paths: list[str] = []
            for path in analysis.api_paths:
                if "{" in path or "}" in path:
                    # A templated route needs a concrete resource id; inventing one is not
                    # reconnaissance.
                    continue
                if path in self._api_paths:
                    continue
                self._api_paths.add(path)
                paths.append(path)
                if len(paths) >= path_budget:
                    break
            summary = json.dumps(
                {
                    "source": "live-recon-bundle-summary",
                    "url": url,
                    "sha256": hashlib.sha256(js.encode("utf-8", "replace")).hexdigest(),
                    "bytes": len(js),
                    "api_paths": paths,
                    "modern_paths": list(analysis.modern_paths[:40]),
                    "graphql_operations": [
                        dict(item) for item in analysis.graphql_operations[:30]
                    ],
                    "websocket_paths": list(analysis.websocket_paths[:20]),
                    "source_map_paths": list(analysis.source_map_paths[:20]),
                    "secret_indicator_counts": dict(
                        analysis.secret_indicator_counts
                    ),
                },
                sort_keys=True,
            ).encode("utf-8")
            evidence_id, _sha = self.evidence_store.save(
                engagement_id=engagement_id,
                evidence_type="LIVE_RECON_BUNDLE_SUMMARY",
                raw_bytes=summary,
                metadata={"origin": origin, "url": url, "kind": "bundle-summary"},
            )
            for path in paths:
                if path not in discovered:
                    discovered.append(path)
                    self._usage["api_paths_found"] += 1
                self.store.create_lead(
                    engagement_id,
                    title=f"API path declared in bundle: {path}",
                    fact=(
                        f"The application's own bundle at {url} declares {path}. "
                        "This is a route the application publishes, not a finding."
                    ),
                    category="ENDPOINT",
                    confidence="LOW",
                    evidence_ids=[evidence_id],
                    future_use="Candidate endpoint for read-only observation.",
                )
            extra_lead_count = 0
            for operation in analysis.graphql_operations[:10]:
                extra_lead_count += 1
                if extra_lead_count > 24:
                    break
                self.store.create_lead(
                    engagement_id,
                    title=(
                        "GraphQL operation declared in bundle: "
                        f"{operation['type']} {operation['name']}"
                    ),
                    fact=(
                        f"The bundle at {url} declares a GraphQL "
                        f"{operation['type']} named {operation['name']}. "
                        "This is a client operation name, not a finding."
                    ),
                    category="GRAPHQL",
                    confidence="LOW",
                    evidence_ids=[evidence_id],
                    future_use="Candidate GraphQL operation for inspection.",
                )
            for ws_path in analysis.websocket_paths[:10]:
                if (
                    not isinstance(ws_path, str)
                    or not ws_path.startswith("/")
                    or ws_path.startswith("//")
                    or "{" in ws_path
                    or "}" in ws_path
                    or is_state_changing_path(ws_path)
                    or is_traversal_path(ws_path)
                ):
                    continue
                if ws_path not in websocket_candidates and len(websocket_candidates) < 10:
                    websocket_candidates.append(ws_path)
                extra_lead_count += 1
                if extra_lead_count > 24:
                    break
                self.store.create_lead(
                    engagement_id,
                    title=f"WebSocket endpoint declared in bundle: {ws_path}",
                    fact=(
                        f"The bundle at {url} declares WebSocket endpoint {ws_path}. "
                        "No WebSocket upgrade/connection was attempted; a bounded "
                        "read-only GET probe may observe endpoint status."
                    ),
                    category="WEBSOCKET",
                    confidence="LOW",
                    evidence_ids=[evidence_id],
                    future_use="Candidate realtime channel for inspection.",
                )
            for map_path in analysis.source_map_paths[:10]:
                extra_lead_count += 1
                if extra_lead_count > 24:
                    break
                self.store.create_lead(
                    engagement_id,
                    title=f"Source map declared in bundle: {map_path}",
                    fact=(
                        f"The bundle at {url} declares source map {map_path}. "
                        "The map was not fetched by reconnaissance."
                    ),
                    category="SOURCE_MAP",
                    confidence="LOW",
                    evidence_ids=[evidence_id],
                    future_use="Candidate client-source disclosure check.",
                )
            for category, count in analysis.secret_indicator_counts.items():
                extra_lead_count += 1
                if extra_lead_count > 24:
                    break
                self.store.create_lead(
                    engagement_id,
                    title=f"Potential secret indicator in bundle: {category}",
                    fact=(
                        f"The bundle at {url} contains {count} literal(s) matching "
                        f"the {category} indicator shape. Values were not stored."
                    ),
                    category="JS_SECRET_INDICATOR",
                    confidence="LOW",
                    evidence_ids=[evidence_id],
                    future_use="Review only through the approved secret-handling workflow.",
                )
        discovered = discovered[: budget["api_paths"]]
        ws_discovered = [
            path for path in websocket_candidates if path not in discovered
        ]
        probe_entries = [(path, "api") for path in discovered] + [
            (path, "websocket") for path in ws_discovered
        ]

        probe_budget = max(0, budget["api_probes"] - self._usage["api_probes"])
        probed = 0
        for path, kind in probe_entries:
            if probed >= probe_budget or len(probe_entries) > path_budget:
                break
            target = origin + path
            if not self._url_is_in_scope(engagement_id, target):
                continue
            response = self._fetch(engagement_id, run_id, target)
            requests_made += 1
            probed += 1
            self._usage["api_probes"] += 1
            if response is None:
                continue
            status = int(response.get("status") or 0)
            accepted = (
                {400, 401, 403, 405, 426}
                if kind == "websocket"
                else {401, 403, 405}
            )
            if not (200 <= status < 300 or status in accepted):
                continue
            if self._discover_feature(
                engagement_id,
                run_id,
                application_id=application_id,
                origin=origin,
                path=path,
                label=(
                    f"WebSocket endpoint {path}"
                    if kind == "websocket"
                    else f"API endpoint {path}"
                ),
                response=response,
                requests_made=1,
            ):
                self._usage["api_endpoints"] += 1
        return requests_made, discovered + ws_discovered

    def _recorded_feature_keys(self, engagement_id: str) -> set[tuple[str, str]]:
        """Feature endpoint paths already persisted for this Engagement/run.

        Both bundle probing and link crawling can reach the same route. Recording
        it once keeps the application map and live-probe selection free of
        duplicate Features/findings; the first observation wins and later
        observations are no-ops. The cache is invalidated when this engine adds a
        Feature so repeated calls remain accurate.
        """
        cache = getattr(self, "_feature_path_cache", None)
        if cache is not None and cache[0] == engagement_id:
            return cache[1]
        keys: set[tuple[str, str]] = set()
        for feature in self.store.list_features(engagement_id):
            evidence_id = str(feature.get("evidence_id") or "")
            if not evidence_id:
                continue
            try:
                payload = json.loads(
                    self.evidence_store.read_verified(
                        evidence_id,
                        accessor="live-recon",
                        purpose="feature-deduplication",
                    )
                )
            except Exception:
                continue
            if not isinstance(payload, dict):
                continue
            for endpoint in payload.get("endpoints", []):
                if isinstance(endpoint, dict) and endpoint.get("path_template"):
                    keys.add(
                        (
                            str(feature.get("application_id") or ""),
                            str(endpoint["path_template"]),
                        )
                    )
        self._feature_path_cache = (engagement_id, keys)
        return keys

    def _discover_feature(
        self,
        engagement_id: str,
        run_id: str,
        *,
        application_id: str,
        origin: str,
        path: str,
        label: str,
        response: dict,
        requests_made: int,
    ) -> bool:
        # A response that arrived from a different host is that host's surface. Recording
        # it under this application would attribute another asset's page to this one.
        final_url = str(response.get("final_url") or origin + path)
        if _hostname(final_url) != _hostname(origin):
            return False
        requested_path = _normalised_path(origin + path)
        if (str(application_id), requested_path) in self._recorded_feature_keys(
            engagement_id
        ):
            return False
        status = int(response.get("status") or 0)
        from research_core.recon_metadata import (
            analyze_recon_metadata,
            record_recon_metadata,
        )

        response_metadata = analyze_recon_metadata(
            response, url=origin + path, origin=origin
        )
        feature_extra: dict[str, object] = {"path": path, "status": status}
        if response_metadata:
            feature_extra["recon_metadata"] = response_metadata
        evidence_id = self._save_observation(
            engagement_id,
            origin=origin,
            url=origin + path,
            label=label,
            response=response,
            extra=feature_extra,
        )
        description = (
            f"Observed {status} at {path}. The surface exists and responded; "
            "security behaviour has not been tested."
            if status in {401, 403, 405}
            else f"Observed {status} at {path}."
        )
        feature = self.store.add_feature(
            engagement_id,
            application_id=application_id,
            name=label,
            description=description,
            evidence_id=evidence_id,
        )
        self.store.add_relationship(
            engagement_id,
            source_type="application",
            source_id=application_id,
            target_type="feature",
            target_id=str(feature["feature_id"]),
            relationship_type="EXPOSES",
            provenance=f"live_recon_run:{run_id}",
            confidence="MEDIUM" if status in {401, 403, 405} else "HIGH",
        )
        self.store.create_lead(
            engagement_id,
            title=f"Feature discovered: {label}",
            fact=description,
            category="FEATURE_DISCOVERY",
            confidence="HIGH" if status < 400 else "MEDIUM",
            evidence_ids=[evidence_id],
            future_use=(
                "Candidate context for security-driven feature investigation. "
                "Discovery is not a finding."
            ),
        )
        cache = getattr(self, "_feature_path_cache", None)
        if cache is not None and cache[0] == engagement_id:
            cache[1].add((str(application_id), requested_path))
        if response_metadata:
            record_recon_metadata(
                self.store,
                engagement_id,
                response_metadata,
                evidence_id=evidence_id,
                url=origin + path,
            )
        return True

    # -- transport ---------------------------------------------------------
    @staticmethod
    def _same_origin_links(body: str, *, origin: str, base_path: str = "/") -> list[str]:
        """Paths linked from a page, filtered to this origin.

        Absolute URLs are parsed and kept only when the host matches the engagement's
        own origin. Protocol-relative and off-host links are dropped, because following
        one is reconnaissance of a host nobody put in scope.
        """
        from urllib.parse import urljoin, urlparse

        base = origin + base_path
        found: list[str] = []
        seen: set[str] = set()
        for match in _LINK.finditer(body or ""):
            raw = match.group(1).strip()
            if not raw:
                continue
            # The traversal check must happen on the *raw* value: `urljoin`
            # normalises `..` away, so a post-join check would never see the
            # sequence. Encoded forms are caught by the shared decoded check.
            if is_traversal_path(raw):
                continue
            absolute = urljoin(base, raw)
            parsed = urlparse(absolute)
            if parsed.scheme not in {"http", "https"}:
                continue
            if f"{parsed.scheme}://{parsed.netloc}" != origin.rstrip("/"):
                # A link off this origin. Not crawled, and not an error: most pages
                # link elsewhere. It is simply not this engagement's surface.
                continue
            path = parsed.path or "/"
            if not path.startswith("/"):
                continue
            # A GET on a logout, confirmation or one-click delete link can change
            # state. Discovery must not be the request that triggers it.
            if is_state_changing_path(
                path + (f"?{parsed.query}" if parsed.query else "")
            ):
                continue
            # A link to a font, image or stylesheet is not application surface. Measured
            # on a real marketing site: the crawl recorded 35 "features", most of them
            # `.woff2`, `.webp`, `.svg` and `.ico` files, which made a shallow result look
            # like a large one. A crawler that follows static assets also spends the
            # program's rate limit on bytes it already has.
            name = path.rsplit("/", 1)[-1].lower()
            if "." in name:
                suffix = "." + name.rsplit(".", 1)[-1]
                if suffix in _STATIC_ASSET_SUFFIXES:
                    continue
            if path in seen:
                continue
            seen.add(path)
            found.append(path)
        return found

    def _crawl(
        self,
        engagement_id: str,
        run_id: str,
        *,
        application_id: str,
        origin: str,
        root_response: dict,
        max_pages: int,
        max_paths: int,
        budget: dict,
    ) -> tuple[int, int, int, list[str]]:
        """Follow same-origin links a bounded distance, breadth first.

        Why this exists: probing a fixed path list finds the paths the list author
        thought of. A real application links its own surface -- the account page links
        the settings page, which links the API it calls -- and reading those links is
        how a crawler discovers a surface nobody enumerated.

        Bounded in three ways, all deliberate: page count, path count, and depth. An
        unbounded crawl generates traffic the program did not authorise, which is the
        same failure as an unbounded wordlist, only harder to interrupt.
        """
        if max_pages <= 0 or max_paths <= 0:
            return 0, 0, 0, []
        requests_made = 0
        features = 0
        endpoints = 0
        visited: list[str] = []
        queue = self._same_origin_links(
            str(root_response.get("body") or ""), origin=origin, base_path="/"
        )
        seen = set(queue)
        pages = 0
        while queue and pages < min(_MAX_CRAWL_PAGES, max_pages) and len(visited) < min(
            _MAX_CRAWL_PATHS, max_paths
        ):
            path = queue.pop(0)
            if path in visited or path == "/":
                continue
            response = self._fetch(engagement_id, run_id, origin + path)
            requests_made += 1
            pages += 1
            self._usage["crawl_pages"] += 1
            if response is None:
                continue
            status = int(response.get("status") or 0)
            if status < 200 or status >= 300:
                if status not in {401, 403}:
                    continue
            visited.append(path)
            if self._discover_feature(
                engagement_id,
                run_id,
                application_id=application_id,
                origin=origin,
                path=path,
                label=f"Linked page {path}",
                response=response,
                requests_made=1,
            ):
                features += 1
                endpoints += 1
            # A page can be an SPA shell; its scripts declare the API routes the
            # seed root does not. Budgets are global, so the first shells win.
            bundle_requests, _bundle_paths = self._discover_bundles(
                engagement_id,
                run_id,
                origin=origin,
                application_id=application_id,
                root=response,
                budget=budget,
            )
            requests_made += bundle_requests
            for child in self._same_origin_links(
                str(response.get("body") or ""), origin=origin, base_path=path
            ):
                if child in seen or child in visited:
                    continue
                seen.add(child)
                queue.append(child)
        return requests_made, features, endpoints, visited

    # -- subdomain enumeration ---------------------------------------------
    #
    # Deliberately narrow. Enumerating names under a domain nobody put in scope is
    # reconnaissance of hosts the program did not authorize, so this runs only for a
    # rule the engagement actually wrote as a wildcard (`*.example.com`), and every
    # candidate is re-checked against that rule before it becomes an asset.
    #
    # The wordlist is built in rather than read from a file. A path to SecLists would
    # make this environment-dependent, which is the one thing the system must not be.
    _SUBDOMAIN_LABELS: tuple[str, ...] = (
        "www", "api", "app", "admin", "portal", "dashboard", "auth", "login",
        "sso", "id", "accounts", "billing", "pay", "payments", "checkout",
        "static", "assets", "cdn", "media", "img", "files", "download",
        "upload", "uploads", "docs", "help", "support", "status", "health",
        "dev", "staging", "stage", "test", "qa", "uat", "sandbox", "demo",
        "internal", "intranet", "corp", "vpn", "mail", "smtp", "imap", "webmail",
        "git", "gitlab", "jenkins", "ci", "build", "registry", "monitor",
        "metrics", "grafana", "kibana", "logs", "trace", "beta", "v2", "v3",
        "graphql", "ws", "socket", "realtime", "search", "cache", "queue",
    )

    # Bounded: a name list that grows without limit is a scanner, and the program
    # authorized recon, not a brute-force campaign.
    _MAX_SUBDOMAIN_CANDIDATES = len(_SUBDOMAIN_LABELS)

    def _enumerate_subdomains(
        self,
        engagement_id: str,
        run_id: str,
        *,
        rules: list,
        resolver: object = None,
    ) -> tuple[list[str], list[str], list[str]]:
        """Resolve candidate labels under a wildcard-scoped domain.

        Returns `(hosts, skipped, limitations)`. `hosts` are fully-qualified names that
        resolved *and* matched a wildcard rule from this engagement. A name that resolves
        but is out of scope is not returned at all -- it is not the engagement's surface.

        Wildcard DNS detection is the part that makes the result usable. If the zone
        answers for a name that cannot exist, then every candidate resolves and the
        enumeration says nothing. That case is reported as a limitation rather than
        producing a list of forty false positives.
        """
        hosts: list[str] = []
        skipped: list[str] = []
        limitations: list[str] = []
        unresolved = 0

        wildcard_suffixes: set[str] = set()
        for rule in rules:
            pattern = str(getattr(rule, "host_pattern", "") or "").strip()
            if pattern.startswith("*."):
                wildcard_suffixes.add(pattern[2:].lower())
        if not wildcard_suffixes:
            return hosts, skipped, [
                "Subdomain enumeration did not run: it requires a wildcard scope rule."
            ]

        targets = resolver if resolver is not None else getattr(self, "resolver", None)
        if targets is None or not callable(getattr(targets, "resolve", None)):
            return hosts, skipped, [
                "Subdomain enumeration did not run: no resolver is available to this "
                "process."
            ]

        for suffix in sorted(wildcard_suffixes):
            # Canary first. A zone that answers for a random label cannot be enumerated
            # meaningfully, and discovering that before the real pass is the difference
            # between a limitation and forty fabricated assets.
            import secrets as _secrets

            canary = f"zetsu-probe-{_secrets.token_hex(6)}.{suffix}"
            try:
                canary_answer = targets.resolve(canary)
            except Exception:
                canary_answer = []
            if canary_answer:
                limitations.append(
                    f"Wildcard DNS is active for {suffix}: a random name resolves, so "
                    "resolved candidates prove nothing and none were recorded."
                )
                continue

            self._usage["enumeration_candidates"] = (
                self._usage.get("enumeration_candidates", 0)
                + len(self._SUBDOMAIN_LABELS)
            )
            for label in self._SUBDOMAIN_LABELS:
                candidate = f"{label}.{suffix}"
                try:
                    addresses = targets.resolve(candidate)
                except Exception as exc:
                    # A name that does not exist is the normal case, not a refusal. The
                    # first version put every non-existent candidate into the run's
                    # `refused` list, which buried four real hosts under sixty names that
                    # simply were not there -- and read as if the program had refused
                    # something. Only a genuine refusal (an address rule, a blocked
                    # family) is reported as one.
                    reason = getattr(exc, "reason", None)
                    code = str(getattr(reason, "value", "") or "")
                    if type(exc).__name__ == "ResolverRefused":
                        if code == "RESOLUTION_FAILED":
                            unresolved += 1
                        else:
                            skipped.append(f"{candidate}: {code or 'refused'}")
                    continue
                if not addresses:
                    continue
                # Re-check scope: the rule decides, not this loop. The parse helper is
                # the same one the rest of recon uses, so a rule that matches here
                # matches there.
                from research_core.domain import parse_target_url

                try:
                    parsed = parse_target_url(f"https://{candidate}/")
                except Exception:
                    skipped.append(candidate)
                    continue
                if not any(
                    getattr(rule, "host_pattern", "") == f"*.{suffix}"
                    and rule.matches(parsed)
                    for rule in rules
                ):
                    skipped.append(candidate)
                    continue
                hosts.append(candidate)
                self.store.add_relationship(
                    engagement_id,
                    source_type="recon_run",
                    source_id=run_id,
                    target_type="host",
                    target_id=candidate,
                    relationship_type="DISCOVERED_BY_DNS",
                    provenance=f"live_recon_run:{run_id}",
                    confidence="HIGH",
                )
        if not hosts:
            limitations.append(
                "Subdomain enumeration resolved no in-scope names."
            )
        if unresolved:
            limitations.append(
                f"{unresolved} candidate name(s) under a wildcard scope did not resolve."
            )
        return hosts, skipped, limitations

    # How many redirect hops recon will follow. A target that redirects more than this is
    # a loop or a deliberate maze, and either way the honest answer is to stop.
    _MAX_REDIRECTS = 5

    def _fetch(
        self, engagement_id: str, run_id: str, url: str
    ) -> dict | None:
        """One read-only request through the Execution Engine, following redirects.

        Measured against a real target: `www.example.com` answered **301** for every
        path, and the engine treated a 301 as "nothing here" -- so a host that redirects
        to its own apex, which is what most real hosts do, appeared to have no surface at
        all. That is the single most common shape of a production web property.

        A redirect is followed only while it stays inside the engagement's scope. An
        out-of-scope destination is *not* fetched, and the fact of it is recorded rather
        than swallowed: "this host redirects somewhere you are not scoped for" is a real
        research finding, and silence about it is what sent the first run looking for a
        network fault that did not exist.

        A refusal is not an error: a host the policy gateway blocks is simply not
        discovered. Recording every refusal as a failure would make a correctly-restricted
        run look broken.
        """
        return self._fetch_following(engagement_id, run_id, url, hop=0)

    def _auth_headers_for(self, url: str) -> tuple[tuple[str, str], ...]:
        """Session headers for this URL, or none.

        Matching is exact-host, case-insensitive. The researcher names the hosts the
        session belongs to; a subdomain or a redirect target is not implied.
        """
        if not self.request_headers:
            return ()
        host = _hostname(url)
        if host in self.auth_hosts:
            return self.request_headers
        return ()

    def _fetch_following(
        self, engagement_id: str, run_id: str, url: str, *, hop: int
    ) -> dict | None:
        # Cleared per request. Without this a refusal kept its reason for the rest of the
        # run, so one host's policy refusal was reported against every later host -- and a
        # later failure looked like a policy decision it had nothing to do with.
        self.last_refusal = ""
        intent = OperationIntent(
            engagement_id,
            "GET",
            url,
            OperationClass.READ_ONLY,
            f"Live recon discovery ({run_id})",
            agent_role=AgentRole.RECON.value,
            request_headers=self._auth_headers_for(url),
        )
        try:
            result = self.execution_engine.execute(intent)
        except Exception as exc:  # pragma: no cover - diagnostic during bring-up
            import os
            if os.environ.get("ZETSU_LIVE_RECON_DEBUG"):
                raise
            # A refusal is not a fault. The live transport raises when the policy or the
            # permit boundary rejects a request, and reporting that as an execution error
            # sent an operator looking for a network problem: measured on a real
            # engagement, where a path exclusion had banned the program's primary host and
            # the report said only "execution_error".
            self.last_refusal = _describe_fetch_exception(exc)
            return None
        status = str(getattr(result, "status", ""))
        # Exact, because `"COMPLETED" in "NOT_COMPLETED"` is true. The status may arrive
        # as an enum (`ExecutionStatus.COMPLETED`) or as its value, so take the last
        # dotted component rather than a substring.
        if status.rsplit(".", 1)[-1] != "COMPLETED":
            # The reason matters to whoever reads the recon report. Reporting every
            # non-completion as "no readable response" sent an operator looking for a
            # network fault when the actual cause was "the host is not in scope" --
            # measured on a real engagement, where `*.example.com` correctly excludes
            # `example.com` and the wildcard apex was refused.
            self.last_refusal = _describe_refusal(status, result)
            return None
        # `ExecutionResult` carries the Evidence id, not the exchange, and a runtime
        # may hand its response back either way. Prefer the in-process exchange when
        # present and fall back to the persisted Evidence, which is the authoritative
        # record the rest of the system reads.
        exchange = getattr(result, "exchange", None)
        response: dict | None = None
        if isinstance(exchange, dict):
            candidate = exchange.get("response")
            if isinstance(candidate, dict):
                response = candidate
        if response is None:
            response = self._response_from_evidence(result)
        if response is None:
            # Completed without a readable exchange is its own failure, not silence.
            self.last_refusal = (
                "the response was completed but no exchange or Evidence record could be read"
            )
            return None
        # A redirect chain means the bytes did not come from the URL that was asked for.
        # Persisting the requested URL as if it answered is how linktr.ee content was
        # recorded as linktree.com evidence. Both are kept; the final URL is the source.
        response = dict(response)
        response.setdefault("requested_url", url)
        response.setdefault("final_url", url)
        return self._follow_once(engagement_id, run_id, url, response, hop=hop)

    def _follow_once(
        self,
        engagement_id: str,
        run_id: str,
        url: str,
        response: dict,
        *,
        hop: int,
    ) -> dict | None:
        """Follow one in-scope redirect hop, or stop and say why."""
        status = int(response.get("status") or 0)
        if status not in {301, 302, 303, 307, 308}:
            return response
        headers = {
            str(key).lower(): str(value)
            for key, value in (response.get("headers") or {}).items()
        }
        location = headers.get("location", "").strip()
        if not location:
            return response
        from urllib.parse import urljoin

        target = urljoin(url, location)
        if hop >= self._MAX_REDIRECTS:
            self.redirect_notes.append(
                f"{url}: stopped after {self._MAX_REDIRECTS} redirects at {target}"
            )
            return response
        scope, scope_reason = self._scope_classification(engagement_id, target)
        if scope is not AssetScopeStatus.IN_SCOPE:
            # Not fetched. Reported, because a redirect out of scope is information: the
            # host exists and is reachable, and the researcher may be scoped for where it
            # points. An unresolved classification is reported as unresolved: saying the
            # scope "does not cover" a target the policy never decided would be a claim
            # the program did not make.
            if scope is AssetScopeStatus.SCOPE_UNRESOLVED:
                note = (
                    f"{url}: redirects to {target}; its scope could not be resolved "
                    f"({scope_reason}); not followed"
                )
                self.scope_unresolved.append(note)
            else:
                note = (
                    f"{url}: redirects to {target}, which this Engagement's scope does "
                    "not cover; not followed"
                )
            self.redirect_notes.append(note)
            return response
        followed = self._fetch_following(engagement_id, run_id, target, hop=hop + 1)
        if followed is None:
            # Read the reason before writing the note: a refusal and an unreadable
            # response are different findings, and collapsing them into "could not be
            # read" hid a policy decision behind what looked like a network fault.
            reason = self.last_refusal
            if reason.startswith("refused by"):
                self.redirect_notes.append(
                    f"{url}: redirect to {target} was refused: {reason}"
                )
            else:
                detail = f" ({reason})" if reason else ""
                self.redirect_notes.append(
                    f"{url}: redirect to {target} could not be read{detail}"
                )
            return response
        self.redirects_followed.append(f"{url} -> {target}")
        # The followed response came from the redirect target, but this surface is
        # the URL that was requested: keep both so live probes re-request the
        # original endpoint (an open-redirect probe must send its parameter to the
        # redirecting path) while final_url/reporting still names where the bytes
        # were served.
        followed = dict(followed)
        followed["requested_url"] = response.get("requested_url") or url
        return followed

    def _scope_classification(
        self, engagement_id: str, url: str
    ) -> tuple[AssetScopeStatus, str]:
        """Classify a URL as in scope, out of scope, or unresolved, with a reason.

        Out of scope is a decision. Unresolved is the absence of one: a malformed
        target, unreadable rules, or no active rules. Reporting the absence as an
        exclusion asserts a program decision that was never made (RA02).
        """
        from research_core.domain import parse_target_url
        from research_core.policy import classify_scope_status

        try:
            parsed = parse_target_url(url)
        except Exception as exc:
            return (
                AssetScopeStatus.SCOPE_UNRESOLVED,
                f"destination cannot be parsed: {exc}",
            )
        try:
            rules = self.store.get_active_scope_rules(engagement_id)
        except Exception as exc:
            return (
                AssetScopeStatus.SCOPE_UNRESOLVED,
                f"active scope rules could not be read: {exc}",
            )
        status = AssetScopeStatus(classify_scope_status(rules, parsed).value)
        if status is AssetScopeStatus.SCOPE_UNRESOLVED:
            return status, "no active scope rules"
        if status is AssetScopeStatus.IN_SCOPE:
            return status, "scope rule matched"
        if any(rule.excluded and rule.matches(parsed) for rule in rules):
            return status, "scope exclusion matched"
        return status, "no scope rule matched"

    def _url_is_in_scope(self, engagement_id: str, url: str) -> bool:
        """Whether a URL falls inside the engagement's active scope rules."""
        status, _reason = self._scope_classification(engagement_id, url)
        return status is AssetScopeStatus.IN_SCOPE

    def _response_from_evidence(self, result: object) -> dict | None:
        evidence_id = getattr(result, "evidence_id", None)
        if not evidence_id:
            return None
        try:
            raw = self.evidence_store.read_verified(
                str(evidence_id),
                accessor="live-recon",
                purpose="recon-observation",
            )
            payload = json.loads(raw)
        except Exception:
            return None
        if not isinstance(payload, dict):
            return None
        response = payload.get("response")
        return response if isinstance(response, dict) else None

    # -- evidence ----------------------------------------------------------
    def _save_observation(
        self,
        engagement_id: str,
        *,
        origin: str,
        url: str,
        label: str,
        response: dict,
        extra: dict,
    ) -> str:
        body = response.get("body")
        if isinstance(body, bytes):
            body = body[:_MAX_BODY_CHARS].decode("utf-8", errors="replace")
        elif isinstance(body, str):
            body = body[:_MAX_BODY_CHARS]
        else:
            body = ""
        headers = response.get("headers") or {}
        if isinstance(headers, dict):
            # A response can set a session cookie; recon does not need it and
            # storing it would put a live credential in Evidence.
            headers = {
                str(key): str(value)
                for key, value in headers.items()
                if str(key).lower() not in {"set-cookie", "authorization"}
            }
        status = int(response.get("status") or 0)
        final_url = str(response.get("final_url") or url)
        requested_url = str(response.get("requested_url") or url)
        body = self._scrub_session_secrets(body)
        headers = {
            str(key): self._scrub_session_secrets(value)
            for key, value in headers.items()
        } if isinstance(headers, dict) else {}
        final_url = self._scrub_session_secrets(final_url)
        requested_url = self._scrub_session_secrets(requested_url)
        same_host_redirect = _hostname(requested_url) == _hostname(final_url)
        endpoint_path = _normalised_path(
            requested_url if same_host_redirect else final_url
        )
        payload = {
            "source": "live-recon",
            "origin": origin,
            "url": final_url,
            "requested_url": requested_url,
            "label": label,
            "request": {"method": "GET", "url": final_url},
            "response": {
                "status": status,
                "headers": headers,
                "body": body,
            },
            # The hypothesis engine derives bounded claim scopes from an `endpoints`
            # array. Live recon previously recorded none, so every discovered
            # feature produced a hypothesis with no executable endpoint and the
            # planner refused it as imprecise -- correctly, but nothing could ever
            # progress. The observed path is the endpoint, and only the methods that
            # actually answered are claimed.
            "endpoints": [
                {
                    "path_template": endpoint_path,
                    "observed_final_path": _normalised_path(final_url),
                    "methods": ["GET"] if status < 500 else [],
                    "function_class": _function_class(status),
                    "security_notes": (
                        "Observed during live reconnaissance; security behaviour "
                        "has not been tested."
                    ),
                    "class_key": "",
                }
            ],
            # Feature Review requires Evidence-backed security assumptions. A
            # live read-only observation establishes only that this surface
            # exists and answers; it does not establish any control. Stating
            # that limitation explicitly lets the independent reconstruction
            # review the surface instead of marking every live Feature's
            # understanding invalid because the list was omitted.
            "security_assumptions": [
                "Live read-only reconnaissance observed this surface answering "
                "a request; authentication, authorization and vulnerability "
                "status have not been established by the observation."
            ],
        }
        payload.update(extra)
        if "recon_metadata" not in extra:
            from research_core.recon_metadata import analyze_recon_metadata

            response_metadata = analyze_recon_metadata(
                response, url=final_url, origin=origin
            )
            if response_metadata:
                payload["recon_metadata"] = response_metadata
        raw = self._scrub_session_secrets(
            json.dumps(payload, sort_keys=True)
        ).encode("utf-8")
        evidence_id, _sha256 = self.evidence_store.save(
            engagement_id=engagement_id,
            evidence_type="LIVE_RECON_OBSERVATION",
            raw_bytes=raw,
            metadata={
                "origin": origin,
                "url": final_url,
                "requested_url": requested_url,
                "label": label,
            },
        )
        return evidence_id

    # -- interpretation ----------------------------------------------------
    @staticmethod
    def _describe(response: dict, *, origin: str) -> tuple[str, str]:
        body = response.get("body")
        if isinstance(body, bytes):
            body = body.decode("utf-8", errors="replace")
        text = body if isinstance(body, str) else ""
        headers = {
            str(key).lower(): str(value)
            for key, value in (response.get("headers") or {}).items()
        }
        title = _TITLE.search(text)
        name = title.group(1).strip()[:120] if title else ""
        if not name:
            name = urlsplit(origin).hostname or origin
        generator = _GENERATOR.search(text)
        fallback = generator.group(1).strip()[:80] if generator else ""
        if not fallback:
            fallback = headers.get("server", "")[:80]
        technology = summarize_fingerprints(response, fallback=fallback)
        if not technology:
            technology = fallback[:80]
        return name, technology

    @staticmethod
    def _sitemap_paths(root_response: dict) -> tuple[str, ...]:
        """Paths a published sitemap lists, same-origin only.

        A sitemap is the program telling us where its surface is. Off-origin entries
        are dropped rather than fetched: following them would be reconnaissance of a
        host that did not publish the sitemap.
        """
        body = root_response.get("body")
        if isinstance(body, bytes):
            body = body.decode("utf-8", errors="replace")
        if not isinstance(body, str) or "<urlset" not in body.lower():
            return ()
        paths: list[str] = []
        for match in _LOC.finditer(body):
            try:
                split = urlsplit(match.group(1))
            except ValueError:
                continue
            if split.scheme not in {"http", "https"}:
                continue
            path = split.path or "/"
            if split.query:
                path = f"{path}?{split.query}"
            # The crawler refuses traversal in a link because following it would
            # test traversal rather than observe surface; a sitemap entry gets the
            # same treatment, including percent-encoded forms.
            if is_traversal_path(path):
                continue
            if is_state_changing_path(path):
                continue
            if path not in paths:
                paths.append(path)
        return tuple(paths)

    @staticmethod
    def _sitemap_index_locations(root_response: dict) -> tuple[str, ...]:
        """Child sitemap URLs declared by a `<sitemapindex>` document."""
        body = root_response.get("body")
        if isinstance(body, bytes):
            body = body.decode("utf-8", errors="replace")
        if not isinstance(body, str) or "<sitemapindex" not in body.lower():
            return ()
        base = str(
            root_response.get("final_url")
            or root_response.get("requested_url")
            or ""
        )
        locations: list[str] = []
        for match in _LOC.finditer(body):
            target = urljoin(base, match.group(1)) if base else match.group(1)
            if target not in locations:
                locations.append(target)
        return tuple(locations)

    def _count(self, engagement_id: str) -> dict:
        assets = self.store.list_assets(engagement_id)
        applications = self.store.list_applications(engagement_id)
        features = self.store.list_features(engagement_id)
        in_scope = [
            item
            for item in assets
            if str(item.get("scope_status")) == AssetScopeStatus.IN_SCOPE.value
        ]
        out = [
            str(item.get("origin"))
            for item in assets
            if str(item.get("scope_status")) == AssetScopeStatus.OUT_OF_SCOPE.value
        ]
        # "endpoints" used to be `len(features)`, which made the number look like a second
        # discovery when it was the first one counted twice. A feature does record the
        # endpoint it was observed at, so that observation is reported under its own name;
        # canonical endpoint *templates* are a later derivation and are counted as such.
        try:
            templates = self.store.list_endpoint_templates(engagement_id)
        except Exception:
            templates = []
        return {
            "assets": len(assets),
            "in_scope_assets": len(in_scope),
            "applications": len(applications),
            "features": len(features),
            "endpoints": len(templates),
            "endpoint_observations": len(features),
            "out_of_scope_origins": out,
        }


def _describe_rule(rule: object) -> str:
    """A short, stable description of the scope rule that authorised an asset."""
    scheme = str(getattr(rule, "scheme", "") or "https")
    host = str(
        getattr(rule, "host_pattern", "")
        or getattr(rule, "host", "")
        or ""
    )
    prefix = str(getattr(rule, "path_prefix", "") or "/")
    if prefix == "/":
        prefix = ""
    port = getattr(rule, "port", None)
    default = 443 if scheme == "https" else 80
    port_part = f":{port}" if port is not None and int(port) != default else ""
    return f"{scheme}://{host}{port_part}{prefix}"


def _hostname(url: str) -> str:
    """The host a URL names, lower-cased, or an empty string if it cannot be parsed."""
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _url_origin(url: str) -> tuple[str, str, int] | None:
    """A comparable (scheme, host, port) identity for a URL, or None.

    Used to decide whether a browser seed belongs to the application being
    discovered. The default port is normalised so `https://a.test` and
    `https://a.test:443` are the same origin.
    """
    try:
        split = urlsplit(url)
        port = split.port
    except ValueError:
        return None
    scheme = split.scheme.lower()
    host = (split.hostname or "").lower()
    if scheme not in {"http", "https"} or not host:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, port


def _normalised_path(url: str) -> str:
    """The path a claim scope refers to, without a query string.

    A claim covers an endpoint, not one query string. Including it would make every
    distinct query a separate endpoint and the scope could never match a recorded
    exchange.
    """
    try:
        split = urlsplit(url)
    except ValueError:
        return "/"
    return split.path or "/"


def _function_class(status: int) -> str:
    """A conservative function class from the observed status alone.

    Reconnaissance cannot know whether a path is an API, a document, or a form
    handler without semantics it does not have. `UNKNOWN` is the honest answer, and
    the hypothesis engine treats it as needing context rather than guessing a class.
    """
    if status in {401, 403, 405}:
        return "UNKNOWN"
    return "UNKNOWN"


class _OriginUnavailable(RuntimeError):
    """The seed origin did not answer, so nothing about it can be discovered.

    Carries the requests already made for that origin. Without it the caller dropped the
    count when the exception crossed the boundary, so a run reported fewer requests than it
    actually sent.
    """

    def __init__(self, message: str, *, requests_made: int = 0) -> None:
        super().__init__(message)
        self.requests_made = requests_made
