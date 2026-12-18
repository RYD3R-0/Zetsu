"""Deterministic technology fingerprinting from observed HTTP responses.

The fingerprint is derived only from the response's header names/values, cookie
names (never cookie values), and bounded body text. It records a short evidence
label per match rather than copying response content, so a fingerprint can be
stored safely in Recon features and Evidence summaries.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

MAX_BODY_CHARS = 131_072

_CONFIDENCE_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


@dataclass(frozen=True)
class TechnologyFingerprint:
    name: str
    category: str
    confidence: str
    evidence: str
    version: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "category": self.category,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "version": self.version,
        }


_HEADER_RULES: tuple[tuple[str, str, str, str], ...] = (
    # (header name, regex, name, category)
    ("server", r"(?i)\bnginx(?:/([\w.]+))?", "nginx", "SERVER"),
    ("server", r"(?i)\bapache(?:/([\w.]+))?", "Apache", "SERVER"),
    ("server", r"(?i)\bmicrosoft-iis(?:/([\w.]+))?", "Microsoft IIS", "SERVER"),
    ("server", r"(?i)\bcaddy\b", "Caddy", "SERVER"),
    ("server", r"(?i)\bgunicorn(?:/([\w.]+))?", "Gunicorn", "SERVER"),
    ("server", r"(?i)\buvicorn\b", "Uvicorn", "SERVER"),
    ("server", r"(?i)\bcloudflare\b", "Cloudflare", "CDN_WAF"),
    ("server", r"(?i)\bopenresty\b", "OpenResty", "SERVER"),
    ("server", r"(?i)\bkestrel\b", "Kestrel", "SERVER"),
    ("x-powered-by", r"(?i)\bphp(?:/([\w.]+))?", "PHP", "LANGUAGE"),
    ("x-powered-by", r"(?i)\bexpress\b", "Express", "FRAMEWORK"),
    ("x-powered-by", r"(?i)\basp\.net\b", "ASP.NET", "FRAMEWORK"),
    ("x-powered-by", r"(?i)\bnext\.js\b", "Next.js", "FRAMEWORK"),
    ("x-powered-by", r"(?i)\bnuxt\b", "Nuxt", "FRAMEWORK"),
    ("x-powered-by", r"(?i)\bdjango\b", "Django", "FRAMEWORK"),
    ("x-powered-by", r"(?i)\brails\b", "Ruby on Rails", "FRAMEWORK"),
    ("x-powered-by", r"(?i)\bphusion passenger\b", "Passenger", "SERVER"),
    ("via", r"(?i)\bvarnish\b", "Varnish", "CACHE"),
    ("cf-ray", r".+", "Cloudflare", "CDN_WAF"),
    ("x-vercel-id", r".+", "Vercel", "PLATFORM"),
    ("x-nextjs-cache", r".+", "Next.js", "FRAMEWORK"),
    ("x-nextjs-prerender", r".+", "Next.js", "FRAMEWORK"),
    ("x-amz-cf-id", r".+", "Amazon CloudFront", "CDN_WAF"),
    ("x-amzn-requestid", r".+", "AWS API Gateway", "CLOUD"),
    ("x-drupal-cache", r".+", "Drupal", "CMS"),
    ("x-drupal-dynamic-cache", r".+", "Drupal", "CMS"),
    ("x-generator", r"(?i)^drupal\s*([\w.]*)", "Drupal", "CMS"),
    ("x-shopify-stage", r".+", "Shopify", "PLATFORM"),
    ("x-aspnet-version", r"([\w.]+)", "ASP.NET", "FRAMEWORK"),
    ("x-aspnetmvc-version", r"([\w.]+)", "ASP.NET MVC", "FRAMEWORK"),
    ("x-runtime", r".+", "Ruby application", "FRAMEWORK"),
    ("x-application-context", r".+", "Spring Boot", "FRAMEWORK"),
    ("x-envoy-upstream-service-time", r".+", "Envoy", "PROXY"),
    ("x-kong-proxy-latency", r".+", "Kong", "GATEWAY"),
    ("x-powered-by", r"(?i)\bflask\b", "Flask", "FRAMEWORK"),
)

_COOKIE_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"(?i)^phpsessid$"), "PHP", "LANGUAGE"),
    (re.compile(r"(?i)^jsessionid$"), "Java", "LANGUAGE"),
    (re.compile(r"(?i)^asp\.net_sessionid$"), "ASP.NET", "FRAMEWORK"),
    (re.compile(r"(?i)^laravel_session$"), "Laravel", "FRAMEWORK"),
    (re.compile(r"(?i)^wordpress_"), "WordPress", "CMS"),
    (re.compile(r"(?i)^django_"), "Django", "FRAMEWORK"),
    (re.compile(r"(?i)^_rails_session$"), "Ruby on Rails", "FRAMEWORK"),
    (re.compile(r"(?i)^connect\.sid$"), "Express", "FRAMEWORK"),
    (re.compile(r"(?i)^ci_session$"), "CodeIgniter", "FRAMEWORK"),
    (re.compile(r"(?i)^next-auth"), "Next.js", "FRAMEWORK"),
    (re.compile(r"(?i)^__secure-next-auth"), "Next.js", "FRAMEWORK"),
    (re.compile(r"(?i)^_shopify_s$"), "Shopify", "PLATFORM"),
)

_BODY_RULES: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (
        re.compile(
            r"""(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']"""
        ),
        "GENERATOR_META",
        "",
        "CMS",
    ),
    (re.compile(r"__NEXT_DATA__|/_next/static/"), "Next.js", "HIGH", "FRAMEWORK"),
    (re.compile(r"/wp-content/|/wp-includes/|wp-json"), "WordPress", "HIGH", "CMS"),
    (re.compile(r"(?i)drupal-settings|/sites/default/files/"), "Drupal", "HIGH", "CMS"),
    (re.compile(r"(?i)/media/jui/|option=com_"), "Joomla", "MEDIUM", "CMS"),
    (re.compile(r"ng-version=|_ngcontent-|ng-app="), "Angular", "MEDIUM", "FRAMEWORK"),
    (re.compile(r"data-reactroot|__REACT_DEVTOOLS|/_app/immutable/"), "React", "MEDIUM", "FRAMEWORK"),
    (re.compile(r"__NUXT__|/_nuxt/"), "Nuxt", "HIGH", "FRAMEWORK"),
    (re.compile(r"data-v-[0-9a-f]{6,}|__VUE__|vue\.runtime"), "Vue.js", "MEDIUM", "FRAMEWORK"),
    (re.compile(r"/@vite/client|__vite__"), "Vite", "MEDIUM", "BUILD_TOOL"),
    (re.compile(r"(?i)webpackJsonp|__webpack_require__|webpackChunk"), "Webpack", "MEDIUM", "BUILD_TOOL"),
    (re.compile(r"(?i)swagger-ui|redoc|openapi\.json"), "OpenAPI UI", "MEDIUM", "API_DOC"),
    (re.compile(r"(?i)graphql-playground|apollo-server|graphiql"), "GraphQL", "MEDIUM", "API"),
    (re.compile(r"(?i)<title>[^<]*grafana"), "Grafana", "MEDIUM", "OBSERVABILITY"),
    (re.compile(r"(?i)<title>[^<]*jenkins"), "Jenkins", "MEDIUM", "CI"),
    (re.compile(r"(?i)<title>[^<]*kibana"), "Kibana", "MEDIUM", "OBSERVABILITY"),
    (re.compile(r"(?i)<title>[^<]*gitlab"), "GitLab", "MEDIUM", "PLATFORM"),
    (re.compile(r"(?i)<title>[^<]*phpmyadmin"), "phpMyAdmin", "MEDIUM", "TOOL"),
    (re.compile(r"(?i)csrfmiddlewaretoken"), "Django", "MEDIUM", "FRAMEWORK"),
    (re.compile(r"(?i)name=[\"']_token[\"']"), "Laravel", "LOW", "FRAMEWORK"),
)

_HEADER_NAMES_WITH_VERSION = {"server", "x-powered-by", "x-aspnet-version", "x-generator"}


def _header_items(response: dict) -> list[tuple[str, str]]:
    raw = response.get("headers") if isinstance(response, dict) else None
    items: list[tuple[str, str]] = []
    if isinstance(raw, dict):
        items = [(str(key).lower(), str(value)) for key, value in raw.items()]
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                items.append((str(item[0]).lower(), str(item[1])))
    return items


def _header_get(items: list[tuple[str, str]], name: str) -> str:
    for key, value in items:
        if key == name:
            return value
    return ""


def fingerprint_response(response: dict) -> list[TechnologyFingerprint]:
    """Return bounded, de-duplicated technology observations for one response."""
    if not isinstance(response, dict):
        return []
    headers = _header_items(response)
    body = response.get("body")
    if isinstance(body, bytes):
        text = body[:MAX_BODY_CHARS].decode("utf-8", errors="replace")
    elif isinstance(body, str):
        text = body[:MAX_BODY_CHARS]
    else:
        text = ""

    found: dict[str, TechnologyFingerprint] = {}

    def add(name: str, category: str, confidence: str, evidence: str, version: str = "") -> None:
        key = f"{category}:{name}".lower()
        existing = found.get(key)
        candidate = TechnologyFingerprint(
            name=name,
            category=category,
            confidence=confidence,
            evidence=evidence,
            version=version[:32],
        )
        if existing is None or _CONFIDENCE_ORDER[confidence] < _CONFIDENCE_ORDER[existing.confidence]:
            found[key] = candidate

    for header_name, pattern, name, category in _HEADER_RULES:
        value = _header_get(headers, header_name)
        if not value:
            continue
        match = re.search(pattern, value)
        if not match:
            continue
        version = ""
        if header_name in _HEADER_NAMES_WITH_VERSION and match.groups():
            version = str(match.group(1) or "")
        add(name, category, "HIGH", f"header:{header_name}", version)

    for cookie_header in [value for key, value in headers if key == "set-cookie"]:
        for part in re.split(r",\s*(?=[^;,=\s]+=[^;,\s]+)", cookie_header):
            first = part.split(";", 1)[0].strip()
            name, separator, _value = first.partition("=")
            if not separator or not name:
                continue
            cookie_name = name.strip()
            for pattern, tech_name, category in _COOKIE_RULES:
                if pattern.search(cookie_name):
                    add(tech_name, category, "MEDIUM", "cookie-name")

    content_type = _header_get(headers, "content-type").lower()
    if "graphql" in content_type:
        add("GraphQL", "API", "HIGH", "header:content-type")

    for pattern, name, confidence, category in _BODY_RULES:
        match = pattern.search(text)
        if not match:
            continue
        if name == "GENERATOR_META":
            value = str(match.group(1) or "").strip()
            if value:
                if "/" in value:
                    token, version = value.split("/", 1)
                else:
                    parts = re.match(
                        r"^([A-Za-z][A-Za-z0-9 ._-]*?)(?:\s+(\d[\w.]*))?$",
                        value,
                    )
                    token = parts.group(1) if parts else value
                    version = (parts.group(2) or "") if parts else ""
                add(
                    str(token).strip()[:60] or value[:60],
                    category,
                    "MEDIUM",
                    "body:generator",
                    str(version).strip()[:32],
                )
            continue
        if not name:
            continue
        add(name, category, confidence, "body:marker")

    return sorted(
        found.values(),
        key=lambda item: (
            _CONFIDENCE_ORDER.get(item.confidence, 9),
            item.category,
            item.name,
        ),
    )[:24]


def summarize_fingerprints(response: dict, *, fallback: str = "") -> str:
    """A compact technology string for application identity."""
    fingerprints = fingerprint_response(response)
    parts: list[str] = []
    seen: set[str] = set()

    def push(text: str) -> None:
        cleaned = str(text or "").strip()
        if not cleaned or cleaned.lower() in seen:
            return
        seen.add(cleaned.lower())
        parts.append(cleaned)

    if fallback:
        push(fallback[:80])
    for item in fingerprints:
        label = item.name + (f" {item.version}" if item.version and item.version not in item.name else "")
        lowered = label.lower()
        if any(
            existing.lower() == item.name.lower()
            or existing.lower().startswith(item.name.lower() + " ")
            for existing in parts
        ):
            continue
        push(label)
        if len("; ".join(parts)) >= 120:
            break
    return "; ".join(parts)[:120]


__all__ = [
    "MAX_BODY_CHARS",
    "TechnologyFingerprint",
    "fingerprint_response",
    "summarize_fingerprints",
]
