"""Deterministic Agent/task capability profiles (EE03).

Capabilities constrain what classes of mock operations a role may request. They
never expand Policy Engine permission; every operation still requires a current
policy check, capability, and applicable approval.
"""
from __future__ import annotations

from research_core.entities import AgentRole

ROLE_CAPABILITIES: dict[str, frozenset[str]] = {
    AgentRole.RECON.value: frozenset({"GET", "HEAD"}),
    AgentRole.HUNTING.value: frozenset({"GET", "HEAD"}),
    AgentRole.HYPOTHESIS.value: frozenset({"GET", "HEAD"}),
    AgentRole.EXECUTION.value: frozenset(
        {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
    ),
    AgentRole.VERIFICATION.value: frozenset({"GET", "HEAD"}),
    AgentRole.CRITIC.value: frozenset({"GET", "HEAD"}),
    AgentRole.LEARNING.value: frozenset(),
    AgentRole.REPORTING.value: frozenset(),
    AgentRole.ORCHESTRATOR.value: frozenset(),
}


def role_allows_method(role: str, method: str) -> bool:
    allowed = ROLE_CAPABILITIES.get(role)
    return bool(allowed) and method.upper() in allowed


def capability_profile(role: str) -> dict[str, object]:
    if role not in ROLE_CAPABILITIES:
        raise ValueError("Unknown Agent role")
    return {
        "role": role,
        "allowed_methods": sorted(ROLE_CAPABILITIES[role]),
        "note": "Capabilities do not grant authorization; per-operation policy still applies.",
    }
