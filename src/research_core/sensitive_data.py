"""Context-aware sensitive-data observation over captured local Evidence.

The analyzer never re-sends values, never mutates raw Evidence, and never stores
raw secret values in its observation records. It records categories, hashes,
locations, contexts, and conservative exposure status.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

from research_core.store import EvidenceStore, Store


_CONTEXT_PATTERNS = (
    ("SYNTHETIC_API_KEY", re.compile(r"\bzetsu_(?:api_key|graphql_key)_[A-Za-z0-9]{8,}\b")),
    ("RESET_TOKEN", re.compile(r"\breset_[A-Za-z0-9_-]{8,}\b")),
    ("SESSION_TOKEN", re.compile(r"\bsess_[A-Za-z0-9_-]{8,}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)
_SENSITIVE_KEYS = {
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "session",
    "session_id",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "set_cookie",
    "reset_token",
}
_URL_TOKEN_PARAMS = {"token", "reset", "reset_token", "session", "key", "api_key"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _safe_url(value: str) -> str:
    try:
        parts = urlparse(value)
    except ValueError:
        return "[invalid-url]"
    return f"{parts.scheme}://{parts.netloc}{parts.path}" if parts.scheme else parts.path


def _origin_of(url: str) -> str:
    """The origin of a captured URL, or "" when it cannot be parsed.

    Used only for comparison, never for a new request: Section 32 forbids
    authorising traffic to an out-of-scope destination from this analysis.
    """
    try:
        split = urlparse(url)
    except ValueError:
        return ""
    if not split.scheme or not split.hostname:
        return ""
    # The port is part of the destination. Dropping it would make two services on
    # one host -- a common shape for a staging panel beside an app -- look like the
    # same origin, and a flow between them would be misclassified as internal.
    port = f":{split.port}" if split.port else ""
    return f"{split.scheme.lower()}://{split.hostname.lower()}{port}"


def _context(
    request: dict,
    *,
    location: str,
    evidence_id: str,
    response_body: dict | None = None,
    engagement_origins: frozenset[str] = frozenset(),
) -> dict[str, object]:
    body = response_body if isinstance(response_body, dict) else {}
    origin = _origin_of(str(request.get("url") or ""))
    # A destination is "third party" only relative to the Engagement's own
    # observed origins. Calling every distinct host external would be wrong in the
    # common case where one program owns several hosts.
    third_party = bool(origin) and bool(engagement_origins) and origin not in engagement_origins
    return {
        "account": str(request.get("account_context") or ""),
        "tenant": str(request.get("tenant") or ""),
        "variation": str(request.get("variation") or ""),
        "method": str(request.get("method") or ""),
        "url": _safe_url(str(request.get("url") or "")),
        "object_owner": str(
            body.get("object_owner")
            or body.get("file_owner")
            or body.get("resource_owner")
            or ""
        ),
        "location": location,
        "evidence_id": evidence_id,
        "origin": origin,
        "third_party": third_party,
        "is_response": location.startswith("response"),
    }


class SensitiveDataAnalyzer:
    def __init__(self, store: Store, evidence_store: object):
        self.store = store
        self.evidence_store = evidence_store

    def _walk(
        self,
        value: object,
        *,
        path: str,
        out: list[tuple[str, str]],
    ) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                child = f"{path}.{key}" if path else str(key)
                lowered = str(key).lower()
                if lowered in _SENSITIVE_KEYS and isinstance(item, str) and item:
                    out.append((f"SENSITIVE_FIELD_{lowered.upper()}", child))
                self._walk(item, path=child, out=out)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                self._walk(item, path=f"{path}[{index}]", out=out)
        elif isinstance(value, str):
            for category, pattern in _CONTEXT_PATTERNS:
                for match in pattern.findall(value):
                    out.append((category, path))
            if any(token in path.lower() for token in ("url", "request.url")):
                try:
                    query = parse_qs(urlparse(value).query)
                except ValueError:
                    query = {}
                for key, values in query.items():
                    if key.lower() in _URL_TOKEN_PARAMS:
                        for item in values:
                            if item:
                                out.append(("URL_TOKEN", path))

    _LEGACY_PATTERNS = {
        "URL_TOKEN": re.compile(
            r"(?i)(?:token|access_token|reset_token|code)=([A-Za-z0-9._~-]{12,})"
        ),
        "BEARER_TOKEN": re.compile(
            r"(?i)authorization:\s*bearer\s+([A-Za-z0-9._~-]{16,})"
        ),
        "API_KEY": re.compile(
            r"(?:AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,})"
        ),
        "SESSION_COOKIE": re.compile(
            r"(?i)(?:session|sessionid|connect\.sid)=([A-Za-z0-9%._-]{16,})"
        ),
        "EMAIL_ADDRESS": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    }

    def analyze(self, engagement_id: str) -> list[dict[str, object]]:
        """Legacy redacted Lead creation plus contextual observations."""
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Sensitive-data analysis requires an Engagement")
        existing_titles = {
            str(lead["title"]) for lead in self.store.list_leads(engagement_id)
        }
        observations: dict[str, dict[str, object]] = {}
        for evidence in self.store.list_evidence(engagement_id):
            evidence_id = str(evidence["evidence_id"])
            raw = self.evidence_store.read_verified(
                evidence_id,
                accessor="sensitive-data-analyzer",
                purpose="sensitive-data-observation",
            )
            text = raw.decode("utf-8", errors="ignore")
            for category, pattern in self._LEGACY_PATTERNS.items():
                matches = pattern.findall(text)
                if not matches:
                    continue
                observation = observations.setdefault(
                    category,
                    {"category": category, "evidence_ids": [], "count": 0},
                )
                observation["evidence_ids"].append(evidence_id)
                observation["count"] = int(observation["count"]) + len(matches)
        leads: list[dict[str, object]] = []
        for category, observation in observations.items():
            title = f"Sensitive-data observation: {category}"
            if title in existing_titles:
                continue
            lead = self.store.create_lead(
                engagement_id,
                title=title,
                fact=(
                    f"Detected {observation['count']} {category} pattern occurrence(s) "
                    "in captured local Evidence. Values are intentionally not copied "
                    "into this observation; presence alone is not a vulnerability."
                ),
                category="SENSITIVE_DATA",
                confidence="MEDIUM",
                evidence_ids=[str(item) for item in observation["evidence_ids"]],
                future_use=(
                    "Context review of data exposure and flow; further validation must "
                    "remain authorized and policy-controlled."
                ),
            )
            leads.append(lead)
            existing_titles.add(title)
        self.analyze_context(engagement_id)
        return leads

    def analyze_context(self, engagement_id: str) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        evidence = self.store.list_evidence(engagement_id)
        occurrences: dict[tuple[str, str], list[dict[str, object]]] = {}
        scanned = 0
        # The Engagement's own origins, gathered in a first pass. A destination
        # outside this set is third party; a destination inside it is the program
        # talking to itself, which Section 32 requires to be distinguished.
        engagement_origins: set[str] = set()
        for candidate in evidence:
            try:
                raw_origin = self.evidence_store.read_verified(
                    str(candidate["evidence_id"]),
                    accessor="sensitive-data-analyzer",
                    purpose="sensitive-data-observation",
                )
                parsed_origin = json.loads(raw_origin)
            except (KeyError, ValueError, FileNotFoundError, json.JSONDecodeError):
                continue
            if isinstance(parsed_origin, dict):
                candidate_request = parsed_origin.get("request")
                if isinstance(candidate_request, dict):
                    found_origin = _origin_of(str(candidate_request.get("url") or ""))
                    if found_origin:
                        engagement_origins.add(found_origin)
        origins = frozenset(engagement_origins)
        for record in evidence:
            evidence_id = str(record["evidence_id"])
            try:
                raw = self.evidence_store.read_verified(
                    evidence_id,
                    accessor="sensitive-data-analyzer",
                    purpose="sensitive-data-observation",
                )
                payload = json.loads(raw)
            except (KeyError, ValueError, FileNotFoundError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict):
                continue
            scanned += 1
            request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
            response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
            response_body = response.get("body") if isinstance(response, dict) else None
            if isinstance(response_body, str):
                try:
                    response_body = json.loads(response_body)
                except json.JSONDecodeError:
                    response_body = None
            found: list[tuple[str, str]] = []
            self._walk(payload, path="", out=found)
            for category, location in found:
                # Recover the value only long enough to hash it.
                value = self._value_at(payload, location)
                if not value:
                    continue
                fingerprint = _fingerprint(value)
                occurrences.setdefault((category, fingerprint), []).append(
                    _context(
                        request,
                        location=location,
                        evidence_id=evidence_id,
                        response_body=(
                            response_body if isinstance(response_body, dict) else None
                        ),
                        engagement_origins=origins,
                    )
                )
        statuses_seen: set[str] = set()
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "DELETE FROM sensitive_data_observations WHERE engagement_id = ?",
                (engagement_id,),
            )
            for (category, fingerprint), items in occurrences.items():
                source = items[0]
                destination = items[-1]
                accounts = {str(item["account"]) for item in items}
                tenants = {str(item["tenant"]) for item in items}
                response_items = [item for item in items if item["is_response"]]
                if response_items and (
                    any(
                        str(item["account"]) != str(source["account"])
                        for item in response_items
                    )
                    or any(
                        item.get("object_owner")
                        and str(item["object_owner"]) != str(item["account"])
                        for item in response_items
                    )
                ):
                    status = "OBSERVED_EXPOSURE"
                    confidence = "MEDIUM"
                elif len(accounts) > 1 or len(tenants) > 1:
                    status = "OBSERVED_FLOW"
                    confidence = "MEDIUM"
                else:
                    status = "OBSERVED_VALUE"
                    confidence = "LOW"
                # Section 32 names POTENTIAL_LEAKAGE separately from a flow, and the
                # distinction is material: a value crossing contexts *within* the
                # program's own origins is a flow to understand, while the same value
                # observed leaving for a destination the program does not own is the
                # case that could be a report. Neither is a vulnerability without
                # verification, so the name must not be read as a conclusion.
                third_party_items = [
                    item for item in items if bool(item.get("third_party"))
                ]
                cross_context = status in {"OBSERVED_EXPOSURE", "OBSERVED_FLOW"}
                if cross_context and third_party_items:
                    status = "POTENTIAL_LEAKAGE"
                    confidence = "MEDIUM"
                impact = (
                    "Sensitive value was observed crossing a context boundary toward "
                    "a destination outside the program's own origins. This is a "
                    "lead, not a finding: third-party reachability and impact "
                    "require claim-specific verification."
                    if status == "POTENTIAL_LEAKAGE"
                    else (
                        "Sensitive value may cross an identity/tenant boundary; "
                        "claim-specific verification is required."
                        if status != "OBSERVED_VALUE"
                        else "Sensitive value observed in a local captured context; "
                        "presence alone is not a vulnerability."
                    )
                )
                statuses_seen.add(status)
                connection.execute(
                    """
                    INSERT INTO sensitive_data_observations
                        (observation_id, engagement_id, evidence_id, category,
                         value_sha256, location, source_context,
                         destination_context, exposure_status, confidence,
                         potential_impact, limitations, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        engagement_id,
                        str(source["evidence_id"]),
                        category,
                        fingerprint,
                        str(source["location"]),
                        json.dumps(source, sort_keys=True),
                        json.dumps(destination, sort_keys=True),
                        status,
                        confidence,
                        impact,
                        "Local synthetic Evidence only; no live replay, token reuse, "
                        "or external destination validation.",
                        _now(),
                    ),
                )
        return {
            "engagement_id": engagement_id,
            "evidence_scanned": scanned,
            "observations": len(occurrences),
            "categories": sorted({category for category, _ in occurrences}),
            "statuses": sorted(statuses_seen),
        }

    @staticmethod
    def _value_at(payload: object, path: str) -> str | None:
        current = payload
        for part in path.split("."):
            if part.endswith("]") and "[" in part:
                base, index = part[:-1].split("[", 1)
                if isinstance(current, dict) and base in current:
                    current = current[base]
                if not isinstance(current, list):
                    return None
                try:
                    current = current[int(index)]
                except (ValueError, IndexError):
                    return None
            elif isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return current if isinstance(current, str) else None

    def list_observations(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM sensitive_data_observations "
                "WHERE engagement_id = ? ORDER BY created_at, observation_id",
                (engagement_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["source_context"] = json.loads(str(item.pop("source_context")))
            item["destination_context"] = json.loads(
                str(item.pop("destination_context"))
            )
            result.append(item)
        return result
