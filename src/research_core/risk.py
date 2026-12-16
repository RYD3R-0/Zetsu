"""Deterministic triage risk bands for findings.

This is a **Zetsu risk band**, not a CVSS score. Zetsu does not store a CVSS
vector, and computing a numeric score from a class name alone would invent
precision the evidence does not support. The band is a small, documented,
deterministic rubric that answers one question for ordering and display: if this
class is real, how bad is it likely to be before the specific target's context is
known?

The rubric is deliberately conservative and is shown with the finding, so a
researcher can disagree with it. It never changes qualification, readiness,
criteria, or panel decisions; those remain evidence-driven.
"""
from __future__ import annotations

import json
import re

RISK_BANDS: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_RISK_RANK = {band: index for index, band in enumerate(RISK_BANDS)}

# Per-subclass band. Every taxonomy subclass is listed so a new class cannot
# silently inherit a default without a reviewer seeing the change here.
SUBCLASS_RISK: dict[str, str] = {
    # Authentication
    "AUTH-01": "HIGH",       # authentication bypass
    "AUTH-02": "CRITICAL",   # account takeover
    "AUTH-03": "HIGH",       # password reset flaw
    "AUTH-04": "HIGH",       # MFA weakness
    "AUTH-05": "MEDIUM",     # session management
    "AUTH-06": "HIGH",       # OAuth/OIDC flaw
    "AUTH-07": "HIGH",       # registration/lifecycle flaw
    # Authorization
    "AZ-01": "HIGH",         # IDOR/BOLA
    "AZ-02": "HIGH",         # BFLA
    "AZ-03": "CRITICAL",     # privilege escalation
    "AZ-04": "HIGH",         # tenant isolation
    "AZ-05": "HIGH",         # mass assignment
    "AZ-06": "HIGH",         # object/function/property boundary
    "AZ-07": "MEDIUM",       # cross-API authorization inconsistency
    # Injection
    "INJ-01": "HIGH",        # reflected XSS
    "INJ-02": "HIGH",        # stored XSS
    "INJ-03": "HIGH",        # DOM XSS
    "INJ-04": "CRITICAL",    # SQL injection
    "INJ-05": "MEDIUM",      # NoSQL injection
    "INJ-06": "CRITICAL",    # OS command injection
    "INJ-07": "CRITICAL",    # SSTI
    "INJ-08": "HIGH",        # LDAP/XPath injection
    "INJ-09": "LOW",         # HTML injection without script execution
    "INJ-10": "HIGH",        # client-side data-flow/DOM security
    # Request forgery, files, deserialization
    "SRF-01": "CRITICAL",    # SSRF
    "SRF-02": "HIGH",        # XXE
    "SRF-03": "MEDIUM",      # path traversal
    "SRF-04": "HIGH",        # unsafe file upload
    "SRF-05": "MEDIUM",      # file retrieval/ownership
    "SRF-06": "MEDIUM",      # file processing/parser
    "SRF-07": "CRITICAL",    # insecure deserialization
    # Browser
    "BRW-01": "HIGH",        # CSRF
    "BRW-02": "MEDIUM",      # CORS
    "BRW-03": "LOW",         # clickjacking
    "BRW-04": "MEDIUM",      # open redirect
    "BRW-05": "HIGH",        # request smuggling
    "BRW-06": "MEDIUM",      # host header
    "BRW-07": "HIGH",        # cache poisoning
    "BRW-08": "HIGH",        # cache deception
    "BRW-09": "MEDIUM",      # origin/referer validation
    # Business logic
    "BL-01": "HIGH",         # workflow bypass
    "BL-02": "HIGH",         # price/quantity/transaction manipulation
    "BL-03": "HIGH",         # race condition
    "BL-04": "HIGH",         # TOCTOU
    "BL-05": "HIGH",         # replay/token reuse
    "BL-06": "HIGH",         # multi-step state authorization
    # Misconfiguration / disclosure
    "MIS-01": "HIGH",        # sensitive information disclosure
    "MIS-02": "HIGH",        # debug/administrative exposure
    "MIS-03": "MEDIUM",      # insecure cloud/storage configuration
    "MIS-04": "INFO",        # security header/browser policy
    "MIS-05": "HIGH",        # backup/sensitive file exposure
    "MIS-06": "HIGH",        # authentication/configuration mistake
    "MIS-07": "MEDIUM",      # caching/infrastructure misconfiguration
}

# Fallback by the broad vulnerability class recorded on a finding.
FAMILY_RISK: dict[str, str] = {
    "BROKEN_ACCESS_CONTROL": "HIGH",
    "ACCESS_CONTROL": "HIGH",
    "INJECTION": "HIGH",
    "AUTHENTICATION": "HIGH",
    "MISCONFIGURATION": "MEDIUM",
    "OPEN_REDIRECT": "MEDIUM",
    "CACHE_POISONING": "HIGH",
    "BROWSER_SECURITY": "MEDIUM",
    "BUSINESS_LOGIC": "HIGH",
    "LOGIC": "HIGH",
    "SSRF": "HIGH",
    "DESERIALIZATION": "CRITICAL",
    "FILE_HANDLING": "HIGH",
}
_DEFAULT_BAND = "MEDIUM"
_SUBCLASS_LABEL = re.compile(r"^([A-Z]{2,4}-\d{2})\b")


def risk_band_for_subclass(subclass_id: str) -> str:
    return SUBCLASS_RISK.get(str(subclass_id or "").strip().upper(), "")


def risk_band_for_family(vulnerability_class: str) -> str:
    family = str(vulnerability_class or "").strip().upper()
    return FAMILY_RISK.get(family, _DEFAULT_BAND)


def finding_subclass(
    finding: dict[str, object],
    hypothesis: dict[str, object] | None = None,
) -> str:
    """The taxonomy subclass behind a finding, from stored evidence only."""
    if hypothesis is not None:
        try:
            scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        except (TypeError, ValueError):
            scope = {}
        dimensions = scope.get("dimensions") if isinstance(scope, dict) else {}
        ids = (
            dimensions.get("subclass_ids")
            if isinstance(dimensions, dict)
            else None
        )
        if isinstance(ids, list) and ids:
            candidate = str(ids[0]).strip().upper()
            if candidate in SUBCLASS_RISK:
                return candidate
    match = _SUBCLASS_LABEL.match(str(finding.get("title") or ""))
    if match and match.group(1) in SUBCLASS_RISK:
        return match.group(1)
    return ""


def risk_band_for_finding(
    finding: dict[str, object],
    hypothesis: dict[str, object] | None = None,
) -> str:
    subclass = finding_subclass(finding, hypothesis)
    if subclass:
        band = risk_band_for_subclass(subclass)
        if band:
            return band
    return risk_band_for_family(str(finding.get("vulnerability_class") or ""))


def summarize_risks(findings: list[dict[str, object]]) -> dict[str, object]:
    counts = {band: 0 for band in RISK_BANDS}
    for item in findings:
        band = str(item.get("risk") or "").upper()
        if band not in counts:
            band = risk_band_for_family(str(item.get("vulnerability_class") or ""))
        counts[band] += 1
    total = sum(counts.values())
    return {"counts": counts, "total": total}


def highest_risk(findings: list[dict[str, object]]) -> str:
    bands = [
        str(item.get("risk") or "").upper()
        for item in findings
        if str(item.get("risk") or "").upper() in _RISK_RANK
    ]
    if not bands:
        return ""
    return min(bands, key=lambda band: _RISK_RANK[band])


__all__ = [
    "FAMILY_RISK",
    "RISK_BANDS",
    "SUBCLASS_RISK",
    "finding_subclass",
    "highest_risk",
    "risk_band_for_family",
    "risk_band_for_finding",
    "risk_band_for_subclass",
    "summarize_risks",
]
