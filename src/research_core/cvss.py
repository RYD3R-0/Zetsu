"""CVSS 3.1 base-vector validation and scoring.

Zetsu's risk band is a deterministic triage hint, not a CVSS score. This module
adds an explicit researcher-assigned CVSS base vector: a score exists only when
the vector is supplied and valid, and is never inferred from a class name or a
finding title. Temporal and environmental metrics are refused rather than
silently ignored, so the stored vector is exactly the base score that is shown.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

# CVSS v3.1 base metric values and the 3.1 specification weights.
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

_CANONICAL_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_ALLOWED_VALUE_KEYS = {
    "AV": set(_AV),
    "AC": set(_AC),
    "PR": set(_PR_UNCHANGED),
    "UI": set(_UI),
    "S": {"U", "C"},
    "C": set(_CIA),
    "I": set(_CIA),
    "A": set(_CIA),
}

SEVERITY_BANDS: tuple[str, ...] = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass(frozen=True)
class CvssScore:
    version: str
    vector: str
    base_score: float
    severity: str
    metrics: dict[str, str]

    def to_dict(self) -> dict[str, object]:
        return {
            "version": self.version,
            "vector": self.vector,
            "base_score": self.base_score,
            "severity": self.severity,
            "metrics": dict(self.metrics),
        }


def severity_for_score(score: float) -> str:
    value = float(score)
    if value <= 0.0:
        return "NONE"
    if value < 4.0:
        return "LOW"
    if value < 7.0:
        return "MEDIUM"
    if value < 9.0:
        return "HIGH"
    return "CRITICAL"


def _round_up(value: float) -> float:
    """CVSS v3.1 Roundup: round up to one decimal, never above 10.0."""
    int_input = int(round(value * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(vector: str) -> tuple[str, dict[str, str], str]:
    """Validate a CVSS 3.0/3.1 base vector.

    Returns ``(version, metrics, canonical_vector)``. Only the eight base
    metrics are accepted. Unknown, duplicated, missing, or invalid metric values
    are refused with a ``ValueError``.
    """
    raw = str(vector or "").strip()
    if not raw:
        raise ValueError("CVSS vector is required")
    parts = raw.split("/")
    prefix = parts[0].strip().upper()
    if prefix not in {"CVSS:3.0", "CVSS:3.1"}:
        raise ValueError(
            "CVSS vector must start with CVSS:3.1 or CVSS:3.0"
        )
    version = prefix.split(":", 1)[1]
    values: dict[str, str] = {}
    for part in parts[1:]:
        token = part.strip()
        if not token:
            raise ValueError("CVSS vector contains an empty component")
        key, separator, value = token.partition(":")
        key = key.strip().upper()
        value = value.strip().upper()
        if not separator or not key or not value:
            raise ValueError(f"CVSS component {token!r} is malformed")
        if key not in _ALLOWED_VALUE_KEYS:
            raise ValueError(
                f"CVSS metric {key!r} is not a base metric; only base metrics are accepted"
            )
        if key in values:
            raise ValueError(f"CVSS metric {key!r} appears more than once")
        if value not in _ALLOWED_VALUE_KEYS[key]:
            raise ValueError(
                f"CVSS metric {key!r} has invalid value {value!r}"
            )
        values[key] = value
    missing = [key for key in _CANONICAL_ORDER if key not in values]
    if missing:
        raise ValueError(
            "CVSS base vector is missing metric(s): " + ", ".join(missing)
        )
    canonical = f"CVSS:{version}/" + "/".join(
        f"{key}:{values[key]}" for key in _CANONICAL_ORDER
    )
    return version, values, canonical


def score_vector(vector: str) -> CvssScore:
    """Validate and score a CVSS 3.1 (or 3.0) base vector."""
    version, metrics, canonical = parse_vector(vector)
    av = _AV[metrics["AV"]]
    ac = _AC[metrics["AC"]]
    scope_changed = metrics["S"] == "C"
    pr_table = _PR_CHANGED if scope_changed else _PR_UNCHANGED
    pr = pr_table[metrics["PR"]]
    ui = _UI[metrics["UI"]]
    confidentiality = _CIA[metrics["C"]]
    integrity = _CIA[metrics["I"]]
    availability = _CIA[metrics["A"]]
    iss = 1.0 - (
        (1.0 - confidentiality)
        * (1.0 - integrity)
        * (1.0 - availability)
    )
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0.0:
        base_score = 0.0
    elif scope_changed:
        base_score = _round_up(min(1.08 * (impact + exploitability), 10.0))
    else:
        base_score = _round_up(min(impact + exploitability, 10.0))
    return CvssScore(
        version=version,
        vector=canonical,
        base_score=base_score,
        severity=severity_for_score(base_score),
        metrics=dict(metrics),
    )


__all__ = [
    "CvssScore",
    "SEVERITY_BANDS",
    "parse_vector",
    "score_vector",
    "severity_for_score",
]
