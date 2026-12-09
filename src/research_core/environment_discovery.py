"""Discover the host environment and decide what is genuinely worth using.

Zetsu runs inside a host it does not own: OpenCode, a bare CLI, a library
embedding, or something not yet written. That host exposes interfaces, tools and
MCP servers, and the set differs per installation. This module answers two
questions the rest of Zetsu needs answered before it reaches for anything the
host offers:

    What is here?          -> `probe_environment()`
    Is any of it worth it? -> `assess_capability()`

Three boundaries are load-bearing, and each is why this module is separate from
`tool_catalog`:

1. **Discovery is not adoption.** A discovered capability is described and
   ranked; it is never registered and never called. `SharedToolCatalog` remains
   the only thing that can authorise a call, and it requires an explicit,
   researcher-approved registration. This module cannot bypass that, and its
   tests prove it cannot.
2. **The host is not an egress path.** A discovered tool does not become a way
   out of the process. `EnvironmentAdapter` hands Zetsu *information*; the scope,
   policy, eligibility and execution authority still decide what happens.
3. **Nothing here imports an MCP client.** The probe reports what the host says
   exists. It does not connect, handshake, or list remote resources. That
   distinction is what keeps `EXTERNAL_MCP_EXECUTION_ENABLED = False` meaningful.

The capability is environment-independent on purpose: `EnvironmentProbe` and
`McpDiscovery` take a *host description* rather than reading global state, so a
different host is a different input, not a different implementation.
"""
from __future__ import annotations

import re
import shutil
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol


class HostInterface(StrEnum):
    """How Zetsu is being driven. Reported, never inferred from privilege."""

    OPENCODE = "OPENCODE"
    CLI = "CLI"
    LIBRARY = "LIBRARY"
    UNKNOWN = "UNKNOWN"


class CapabilityBenefit(StrEnum):
    """Whether an available capability is actually worth reaching for."""

    HIGH = "HIGH"
    MODERATE = "MODERATE"
    LOW = "LOW"
    NOT_BENEFICIAL = "NOT_BENEFICIAL"


class McpEffect(StrEnum):
    """What an MCP server would let Zetsu do, before any approval."""

    READ_ONLY = "READ_ONLY"
    EXTERNAL_EFFECT = "EXTERNAL_EFFECT"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class HostFacts:
    """What the host reports about itself.

    Deliberately plain data. The probe does not read the environment; a caller
    that knows the host supplies these facts, which is what makes the module
    testable and keeps it from smuggling in host-specific assumptions.
    """

    interface: HostInterface = HostInterface.UNKNOWN
    executable: str = ""
    available_binaries: tuple[str, ...] = ()
    mcp_servers: tuple[dict[str, Any], ...] = ()
    can_spawn_subprocess: bool = False
    filesystem_scope: str = ""


@dataclass(frozen=True)
class CapabilityAssessment:
    name: str
    benefit: CapabilityBenefit
    purpose: str
    limitations: tuple[str, ...]
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "benefit": self.benefit.value,
            "purpose": self.purpose,
            "limitations": list(self.limitations),
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class EnvironmentReport:
    interface: HostInterface
    executable: str
    capabilities: tuple[CapabilityAssessment, ...]
    mcp_candidates: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    warnings: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "interface": self.interface.value,
            "executable": self.executable,
            "capabilities": [item.to_dict() for item in self.capabilities],
            "mcp_candidates": list(self.mcp_candidates),
            "warnings": list(self.warnings),
        }

    def beneficial(self) -> list[CapabilityAssessment]:
        """Capabilities worth reaching for, most useful first."""
        order = {
            CapabilityBenefit.HIGH: 0,
            CapabilityBenefit.MODERATE: 1,
            CapabilityBenefit.LOW: 2,
            CapabilityBenefit.NOT_BENEFICIAL: 3,
        }
        return sorted(
            (
                item
                for item in self.capabilities
                if item.benefit
                in {CapabilityBenefit.HIGH, CapabilityBenefit.MODERATE}
            ),
            key=lambda item: (order[item.benefit], item.name),
        )


# What a capability is for, and what it cannot do. Keyed by the binary or tool
# name a host reports. Anything not listed is assessed as UNKNOWN, not assumed
# useful -- an unrecognised binary is not a benefit.
_KNOWN_CAPABILITIES: dict[str, tuple[str, tuple[str, ...]]] = {
    "git": (
        "Repository history, diffs, and blame for source-assisted review.",
        ("Local repositories only.", "No remote operations without explicit intent."),
    ),
    "rg": (
        "Fast local content search across a checkout.",
        ("Reads files the process can already read.",),
    ),
    "python3": (
        "Run local analysis and Zetsu's own deterministic tooling.",
        ("Whatever it runs inherits this process's permissions.",),
    ),
    "node": (
        "Run local JavaScript analysis tooling.",
        ("No network access is implied by having the binary.",),
    ),
    "docker": (
        "Isolated local containers for controlled practice.",
        (
            "Requires a daemon; container escape is a real risk to weigh.",
            "Not a substitute for target authorization.",
        ),
    ),
}

# Names that would change the assessment from "useful" to "dangerous to assume".
_EFFECTFUL_BINARIES = frozenset({"curl", "wget", "nc", "netcat", "nmap", "ssh", "scp"})


def probe_environment(facts: HostFacts) -> EnvironmentReport:
    """Assess what the host reports. Pure: no I/O, no environment reads."""
    capabilities: list[CapabilityAssessment] = []
    warnings: list[str] = []

    for binary in facts.available_binaries:
        name = str(binary).strip()
        if not name:
            continue
        known = _KNOWN_CAPABILITIES.get(name)
        if name in _EFFECTFUL_BINARIES:
            # Present is not permitted. A network binary in the environment is a
            # fact to record, not a capability to reach for: using it would be an
            # egress path that bypasses the broker entirely.
            capabilities.append(
                CapabilityAssessment(
                    name=name,
                    benefit=CapabilityBenefit.NOT_BENEFICIAL,
                    purpose="Network-capable binary present in the host.",
                    limitations=(
                        "Must never be used as an egress path; all target access "
                        "goes through the Egress Broker.",
                    ),
                    reasons=(
                        "Presence is not permission. Reaching for this would "
                        "bypass the single-use permit and scope checks.",
                    ),
                )
            )
            warnings.append(
                f"{name} is available but is not an authorised egress path."
            )
            continue
        if known is None:
            capabilities.append(
                CapabilityAssessment(
                    name=name,
                    benefit=CapabilityBenefit.LOW,
                    purpose="Unrecognised binary.",
                    limitations=("Effect unknown; not assessed as a benefit.",),
                    reasons=(
                        "An unrecognised tool is not assumed useful, because "
                        "assuming so is how an unknown capability gets used.",
                    ),
                )
            )
            continue
        purpose, limitations = known
        capabilities.append(
            CapabilityAssessment(
                name=name,
                benefit=CapabilityBenefit.MODERATE,
                purpose=purpose,
                limitations=limitations,
                reasons=("Known local capability with a bounded purpose.",),
            )
        )

    if facts.can_spawn_subprocess:
        capabilities.append(
            CapabilityAssessment(
                name="subprocess",
                benefit=CapabilityBenefit.MODERATE,
                purpose="Run bounded local analysis in an isolated process.",
                limitations=(
                    "Inherits this process's permissions unless isolated.",
                    "Must not be used to reach a target.",
                ),
                reasons=("Needed for sandboxed practice; not an egress path.",),
            )
        )

    mcp_candidates = discover_mcp_servers(facts.mcp_servers)
    if mcp_candidates:
        capabilities.append(
            CapabilityAssessment(
                name="mcp",
                benefit=CapabilityBenefit.MODERATE,
                purpose=(
                    f"{len(mcp_candidates)} host MCP server(s) could provide "
                    "read-only context after researcher approval."
                ),
                limitations=(
                    "Each server must be approved and registered explicitly.",
                    "Execution stays disabled until "
                    "EXTERNAL_MCP_EXECUTION_ENABLED is deliberately changed.",
                ),
                reasons=("Discovery is a proposal, not an activation.",),
            )
        )

    return EnvironmentReport(
        interface=facts.interface,
        executable=facts.executable,
        capabilities=tuple(capabilities),
        mcp_candidates=tuple(mcp_candidates),
        warnings=tuple(warnings),
    )


# Tool names that identify a browser-automation MCP server. Matched as a
# declaration of *kind*, never as trust: a server that calls itself a browser server
# is still unregistered until the Tool Authority says otherwise.
_BROWSER_MCP_TOOL_HINTS = ("browser_navigate", "browser_snapshot", "browser_click")
_BROWSER_MCP_NAME_HINTS = ("playwright", "puppeteer", "browser")


def discover_browser_server(
    servers: tuple[dict[str, Any], ...] | list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Find a browser-automation MCP server among the host's configured servers.

    Returns a *proposal*: which server, why it was identified, and what it would
    take to use it. It does not connect, does not attach an executor, and does not
    mark anything ready.

    Identification uses the declared tool surface first and the server name second,
    because a name is a label and a tool list is a contract. A server named
    "browser" with no browser tools is not a browser server.
    """
    for server in servers:
        name = str(server.get("name") or "").strip()
        if not name:
            continue
        tools = [str(item) for item in server.get("tools") or []]
        declared = {tool.lower() for tool in tools}
        by_tool = any(hint in declared for hint in _BROWSER_MCP_TOOL_HINTS)
        by_name = any(hint in name.lower() for hint in _BROWSER_MCP_NAME_HINTS)
        if not (by_tool or by_name):
            continue
        return {
            "server": name,
            "identified_by": "tool_surface" if by_tool else "server_name",
            "tools": tools,
            "command": list(server.get("command") or []),
            "effect": McpEffect.READ_ONLY.value
            if by_tool
            else McpEffect.UNKNOWN.value,
            "requires_researcher_approval": True,
            "registered": False,
            "executable": False,
            "limitations": [
                "Navigation is read-only, but a browser executes page JavaScript.",
                "A page can reach the network itself; the browser must be pointed at "
                "an authorised destination and nothing else.",
                "Client-side discovery is only meaningful against a target the "
                "researcher has authorised.",
            ],
            "note": (
                "Candidate only. Registration requires an explicit "
                "SharedToolCatalog.register_external_mcp call and execution "
                "requires approval, exactly as for any other external tool."
            ),
        }
    return None


def discover_mcp_servers(
    servers: tuple[dict[str, Any], ...] | list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Describe host MCP servers as *candidates*, never as registrations.

    The returned shape is a proposal a researcher can act on: what the server is,
    what effect using it would have, and what permission it would need. Nothing
    here registers a contract, attaches an executor, or opens a connection.
    """
    candidates: list[dict[str, Any]] = []
    for server in servers:
        name = str(server.get("name") or "").strip()
        if not name:
            continue
        tools = [str(item) for item in server.get("tools") or []]
        declared_effect = str(server.get("effect") or "").strip().upper()
        if declared_effect in {item.value for item in McpEffect}:
            effect = McpEffect(declared_effect)
        else:
            effect = _infer_mcp_effect(name, tools)
        candidates.append(
            {
                "server": name,
                "tools": tools,
                "effect": effect.value,
                "proposed_permissions": [f"mcp:{_slug(name)}"],
                "requires_researcher_approval": True,
                "registered": False,
                "executable": False,
                "note": (
                    "Candidate only. Registration requires an explicit "
                    "SharedToolCatalog.register_external_mcp call, and execution "
                    "requires EXTERNAL_MCP_EXECUTION_ENABLED."
                ),
            }
        )
    return candidates


_EFFECT_HINTS = re.compile(
    r"(?i)\b(?:write|create|update|delete|send|post|push|submit|execute|run|"
    r"deploy|modify|upload|merge|close|comment)\b"
)


def _infer_mcp_effect(name: str, tools: list[str]) -> McpEffect:
    """Infer effect from declared tool names. Unknown stays unknown.

    Deliberately does not default to READ_ONLY: a server whose surface cannot be
    classified is reported UNKNOWN so a researcher has to look, rather than
    receiving a reassuring label nobody verified.
    """
    surface = " ".join([name, *tools])
    if not tools:
        return McpEffect.UNKNOWN
    if _EFFECT_HINTS.search(surface):
        return McpEffect.EXTERNAL_EFFECT
    return McpEffect.READ_ONLY


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-") or "server"


class EnvironmentProbe(Protocol):
    """A host-specific way to produce `HostFacts`.

    Implementations differ per host; the assessment logic does not. This is the
    seam that keeps the capability environment-independent.
    """

    name: str

    def facts(self) -> HostFacts: ...


class OpenCodeProbe:
    """Reads only what OpenCode states about itself.

    It does not call any MCP server, import an MCP client, or inspect the
    researcher's configuration beyond what is handed to it.
    """

    name = "opencode"

    def __init__(
        self,
        *,
        mcp_servers: tuple[dict[str, Any], ...] = (),
        available_binaries: tuple[str, ...] = (),
        can_spawn_subprocess: bool = True,
        filesystem_scope: str = "",
    ):
        self._mcp_servers = mcp_servers
        self._available_binaries = available_binaries
        self._can_spawn_subprocess = can_spawn_subprocess
        self._filesystem_scope = filesystem_scope

    def facts(self) -> HostFacts:
        return HostFacts(
            interface=HostInterface.OPENCODE,
            executable=shutil.which("opencode") or "opencode",
            available_binaries=self._available_binaries,
            mcp_servers=self._mcp_servers,
            can_spawn_subprocess=self._can_spawn_subprocess,
            filesystem_scope=self._filesystem_scope,
        )


def assess_capability(
    name: str, *, purpose: str, has_network: bool, requires_approval: bool
) -> CapabilityAssessment:
    """Judge a single capability on benefit, separately from permission.

    Benefit and authorisation are different questions. A capability can be highly
    beneficial and still require approval, and this returns only the first
    answer -- the caller must never read `benefit` as permission.
    """
    reasons: list[str] = []
    limitations: list[str] = []
    if has_network:
        benefit = CapabilityBenefit.NOT_BENEFICIAL
        reasons.append(
            "Network capability is not adopted as an environment benefit; target "
            "access belongs to the Egress Broker."
        )
        limitations.append("Would bypass the broker if used directly.")
    elif requires_approval:
        benefit = CapabilityBenefit.MODERATE
        reasons.append("Useful, but gated on researcher approval.")
    else:
        benefit = CapabilityBenefit.HIGH
        reasons.append("Local, bounded, and requires no new authorisation.")
    return CapabilityAssessment(
        name=name,
        benefit=benefit,
        purpose=purpose,
        limitations=tuple(limitations),
        reasons=tuple(reasons),
    )
