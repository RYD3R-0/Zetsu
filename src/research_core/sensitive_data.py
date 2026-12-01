"""Evidence-driven sensitive-data observation (EA07).

The analyzer reads already-captured, integrity-checked local Evidence and
creates redacted observation Leads. It never replays a value, contacts a
destination, or declares a vulnerability solely because a pattern matched.
"""
from __future__ import annotations

import re

from research_core.store import EvidenceStore, Store

_PATTERNS = {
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


class SensitiveDataAnalyzer:
    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    def analyze(self, engagement_id: str) -> list[dict[str, object]]:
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
            for category, pattern in _PATTERNS.items():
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
        return leads
