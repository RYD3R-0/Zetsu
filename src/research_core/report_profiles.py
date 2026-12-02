"""Local report profiles and section validation (approved local scope only)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ReportProfile:
    name: str
    required_sections: tuple[str, ...]
    title_prefix: str = ""


PROFILES = {
    "default": ReportProfile(
        "default",
        ("summary", "impact", "reproduction", "evidence"),
    ),
    "concise": ReportProfile(
        "concise",
        ("summary", "impact", "evidence"),
    ),
    "detailed": ReportProfile(
        "detailed",
        ("summary", "impact", "reproduction", "evidence", "limitations"),
    ),
}


def get_profile(name: str) -> ReportProfile:
    try:
        return PROFILES[name]
    except KeyError as exc:
        raise ValueError("Unknown local report profile") from exc


def validate_body(body_markdown: str, profile_name: str = "default") -> dict[str, object]:
    profile = get_profile(profile_name)
    text = body_markdown.lower()
    aliases = {
        "summary": ("## summary",),
        "impact": ("## impact", "## business impact"),
        "reproduction": ("## reproduction", "## proof of concept"),
        "evidence": ("## evidence", "## evidence and provenance"),
        "limitations": ("## limitations", "## impact and limitations"),
    }
    checks = {
        section: any(
            alias in text for alias in aliases.get(section, (f"## {section}",))
        )
        for section in profile.required_sections
    }
    return {
        "profile": profile.name,
        "checks": checks,
        "complete": all(checks.values()),
        "missing": [name for name, value in checks.items() if not value],
    }
