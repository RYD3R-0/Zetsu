"""Dynamic capability and tool selection with explicit contracts and provenance.

This module is an advisor, not an authority. It matches an investigation claim
scope to the configured runtime capabilities that can actually execute it,
ranks them by relevance, reliability, evidence quality, cost and execution risk,
avoids redundant repeat selections, and records governed improvement proposals
when no configured capability exists. Selection never grants execution
authority: the policy gateway, permit issuer, effect authoriser and approvals
remain mandatory.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from research_core.environment_discovery import (
    CapabilityBenefit,
    EnvironmentReport,
)

TRUST_REVIEWED_LOCAL = "REVIEWED_LOCAL"
TRUST_SYNTHETIC = "SYNTHETIC"
TRUST_UNTRUSTED_EXTERNAL = "UNTRUSTED_EXTERNAL"


@dataclass(frozen=True)
class CapabilityProfile:
    capability_id: str
    description: str
    objective_classes: tuple[str, ...]
    input_contract: tuple[str, ...] = ()
    output_contract: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    trust: str = TRUST_REVIEWED_LOCAL
    risk: str = "READ_ONLY"
    reliability: float = 0.8
    cost: float = 0.5
    evidence_quality: float = 0.8
    requires_network: bool = False
    configured: bool = True
    restrictions: tuple[str, ...] = ()
    source: str = "builtin"

    def as_dict(self) -> dict[str, object]:
        return {
            "capability_id": self.capability_id,
            "description": self.description,
            "objective_classes": list(self.objective_classes),
            "input_contract": list(self.input_contract),
            "output_contract": list(self.output_contract),
            "limitations": list(self.limitations),
            "trust": self.trust,
            "risk": self.risk,
            "reliability": self.reliability,
            "cost": self.cost,
            "evidence_quality": self.evidence_quality,
            "requires_network": self.requires_network,
            "configured": self.configured,
            "restrictions": list(self.restrictions),
            "source": self.source,
        }


def default_execution_capabilities(
    *,
    browser_configured: bool = False,
    oast_configured: bool = False,
    parser_pair_configured: bool = True,
    mock_configured: bool = True,
) -> list[CapabilityProfile]:
    """The reviewed Zetsu execution capabilities and their real restrictions."""
    from research_core.live_class_attempt import LiveClassAttemptService

    live_classes = tuple(
        sorted(
            set(LiveClassAttemptService.DEFAULT_ENABLED_SUBCLASSES)
            | set(LiveClassAttemptService.DEFAULT_STATE_CHANGING_SUBCLASSES)
        )
    )
    return [
        CapabilityProfile(
            capability_id="live-class-sweep",
            description=(
                "Governed read-only live class probes and approval-bound "
                "state-changing probes through the policy gateway and permits."
            ),
            objective_classes=live_classes,
            input_contract=("feature", "endpoint", "subclass_ids", "operation"),
            output_contract=("encrypted_evidence", "class_verifier_verdict"),
            limitations=(
                "State-changing probes require exact fingerprint-bound approvals.",
                "No target request may bypass scope, policy, permit or Evidence.",
            ),
            trust=TRUST_REVIEWED_LOCAL,
            risk="READ_ONLY",
            reliability=0.95,
            cost=0.5,
            evidence_quality=0.95,
            requires_network=True,
            configured=True,
            restrictions=("scope/policy/permit mandatory",),
            source="live_class_attempt",
        ),
        CapabilityProfile(
            capability_id="oast-receiver",
            description="Controlled OAST callback issuance and correlation for SSRF/XXE.",
            objective_classes=("SRF-01", "SRF-02"),
            input_contract=("engagement_id", "label", "ttl_seconds"),
            output_contract=("callback_url", "encrypted_callback_evidence"),
            limitations=("Requires an explicitly configured receiver/base URL.",),
            trust=TRUST_REVIEWED_LOCAL,
            risk="READ_ONLY",
            reliability=0.95,
            cost=0.4,
            evidence_quality=0.95,
            requires_network=True,
            configured=bool(oast_configured),
            restrictions=("receiver required", "loopback/default controlled"),
            source="oast",
        ),
        CapabilityProfile(
            capability_id="browser-dom-probe",
            description="Governed loopback read-only browser DOM XSS canary probe.",
            objective_classes=("INJ-03",),
            input_contract=("hypothesis_id", "attempt_id", "local_lab"),
            output_contract=("browser_dom_evidence", "dom_verifier_verdict"),
            limitations=("Loopback-only; requires an explicitly configured browser.",),
            trust=TRUST_REVIEWED_LOCAL,
            risk="READ_ONLY",
            reliability=0.9,
            cost=0.7,
            evidence_quality=0.9,
            requires_network=True,
            configured=bool(browser_configured),
            restrictions=("loopback local_lab only", "no form submission"),
            source="browser_dom_attempt",
        ),
        CapabilityProfile(
            capability_id="browser-client-flow",
            description="Governed loopback browser source-to-sink flow instrumentation.",
            objective_classes=("INJ-10",),
            input_contract=("hypothesis_id", "attempt_id", "local_lab"),
            output_contract=("browser_flow_evidence", "flow_verifier_verdict"),
            limitations=(
                "Loopback-only; requires an explicitly configured browser; constant "
                "instrumentation script with bounded flow facts.",
            ),
            trust=TRUST_REVIEWED_LOCAL,
            risk="READ_ONLY",
            reliability=0.9,
            cost=0.75,
            evidence_quality=0.9,
            requires_network=True,
            configured=bool(browser_configured),
            restrictions=("loopback local_lab only", "no active browser DAST"),
            source="browser_flow_attempt",
        ),
        CapabilityProfile(
            capability_id="parser-pair",
            description=(
                "Loopback native HTTP parser-pair probe with explicit CL/TE "
                "boundary models and exact approval binding."
            ),
            objective_classes=("BRW-05",),
            input_contract=("hypothesis_id", "attempt_id", "local_lab", "approval_id"),
            output_contract=("parser_pair_evidence", "parser_pair_verdict"),
            limitations=(
                "Loopback-only in this release; one bounded raw probe per approval.",
            ),
            trust=TRUST_REVIEWED_LOCAL,
            risk="STATE_CHANGING",
            reliability=0.85,
            cost=0.6,
            evidence_quality=0.9,
            requires_network=True,
            configured=bool(parser_pair_configured),
            restrictions=("loopback local_lab only", "exact approval required"),
            source="parser_pair",
        ),
        CapabilityProfile(
            capability_id="mock-class-runtime",
            description="Deterministic local fixture runtime for mock validation.",
            objective_classes=("*",),
            input_contract=("scope",),
            output_contract=("fixture_evidence",),
            limitations=("Not a live target; deterministic fixture evidence only.",),
            trust=TRUST_SYNTHETIC,
            risk="READ_ONLY",
            reliability=0.99,
            cost=0.1,
            evidence_quality=0.4,
            requires_network=False,
            configured=bool(mock_configured),
            restrictions=("mock-only",),
            source="execution",
        ),
    ]


class CapabilityRouter:
    """Advisory, explainable capability and tool selection."""

    def __init__(
        self,
        *,
        store: object | None = None,
        profiles: list[CapabilityProfile] | tuple[CapabilityProfile, ...] | None = None,
        tool_catalog: object | None = None,
        environment: EnvironmentReport | None = None,
    ):
        self.store = store
        self.profiles = list(profiles or default_execution_capabilities())
        self.tool_catalog = tool_catalog
        self.environment = environment

    def environment_summary(self) -> dict[str, object]:
        if self.environment is None:
            return {"available": [], "warnings": ["no host environment report supplied"]}
        return {
            "interface": self.environment.interface.value,
            "beneficial": [
                item.name
                for item in self.environment.beneficial()
            ],
            "not_beneficial": [
                item.name
                for item in self.environment.capabilities
                if item.benefit is CapabilityBenefit.NOT_BENEFICIAL
            ],
            "warnings": list(self.environment.warnings),
        }

    def _tool_contracts(self) -> list[dict[str, object]]:
        if self.tool_catalog is None or not callable(
            getattr(self.tool_catalog, "catalog", None)
        ):
            return []
        try:
            return list(self.tool_catalog.catalog())
        except Exception:
            return []

    def select_tools(
        self,
        purpose: str,
        *,
        available_arguments: tuple[str, ...] = (),
        limit: int = 3,
    ) -> dict[str, object]:
        """Rank catalog tools for a local support objective.

        Unknown/disabled external tools are reported, never returned as usable.
        Selection is advisory: a caller still needs a ToolAuthority grant.
        """
        text = str(purpose or "").strip().lower()
        tokens = {token for token in text.replace("_", " ").replace("-", " ").split() if token}
        arguments = {str(item) for item in available_arguments}
        ranked: list[dict[str, object]] = []
        unavailable: list[dict[str, object]] = []
        for contract in self._tool_contracts():
            name = str(contract.get("tool_name") or "")
            tool_kind = str(contract.get("kind") or "")
            risk = str(contract.get("risk") or "")
            description = str(contract.get("description") or "").lower()
            input_keys = set(contract.get("input_keys") or [])
            if tool_kind != "LOCAL":
                unavailable.append(
                    {
                        "tool_name": name,
                        "reason": "external MCP tool is disabled and requires an "
                        "explicit external entry point and review",
                    }
                )
                continue
            if arguments and not arguments.issubset(input_keys):
                unavailable.append(
                    {
                        "tool_name": name,
                        "reason": "input contract does not match the available arguments",
                    }
                )
                continue
            name_text = name.lower().replace("_", " ")
            keyword_hits = sum(
                1
                for token in tokens
                if token in description or token in name_text
            )
            risk_penalty = {"READ_ONLY": 0.0, "STATE_CHANGING": 0.2}.get(risk, 0.4)
            score = round(
                0.45 * (1.0 if keyword_hits else 0.1)
                + 0.35 * (1.0 if risk == "READ_ONLY" else 0.5)
                + 0.20
                - risk_penalty,
                4,
            )
            ranked.append(
                {
                    "tool_name": name,
                    "score": score,
                    "risk": risk,
                    "input_keys": sorted(input_keys),
                    "keyword_hits": keyword_hits,
                    "rationale": (
                        "local read-only catalog tool matching the objective"
                        if keyword_hits
                        else "local fallback tool; weak objective match"
                    ),
                    "requires_grant": True,
                }
            )
        ranked.sort(key=lambda item: (-float(item["score"]), str(item["tool_name"])))
        environment_tools = self.environment_summary()
        return {
            "purpose": purpose,
            "selected": ranked[: max(1, int(limit))],
            "unavailable": unavailable,
            "environment": environment_tools,
            "authorization": "ADVISORY_ONLY_SELECTION_DOES_NOT_GRANT_AUTHORITY",
            "note": "Every tool call still requires a valid ToolAuthority grant and audit.",
        }

    def reconcile_tool_results(
        self, results: list[dict[str, object]]
    ) -> dict[str, object]:
        """Detect conflicting tool results instead of silently choosing one."""
        keys: dict[str, set[str]] = {}
        for result in results:
            if not isinstance(result, dict):
                continue
            data = result.get("data") if isinstance(result.get("data"), dict) else result
            for key, value in (data or {}).items():
                rendered = str(value)
                keys.setdefault(str(key), set()).add(rendered)
        conflicts = {
            key: sorted(values) for key, values in keys.items() if len(values) > 1
        }
        return {
            "consistent": not conflicts,
            "conflicts": conflicts,
            "resolution": (
                "NO_CONFLICT"
                if not conflicts
                else "CONFLICT_REQUIRES_INDEPENDENT_REVIEW"
            ),
        }

    def select_for_scope(
        self,
        engagement_id: str | None,
        scope: dict[str, object] | None,
        *,
        attempted_capabilities: set[str] | None = None,
        objective: str = "",
        allow_unconfigured: bool = False,
    ) -> dict[str, object]:
        dimensions = (
            scope.get("dimensions", {}) if isinstance(scope, dict) else {}
        )
        if not isinstance(dimensions, dict):
            dimensions = {}
        raw_ids = dimensions.get("subclass_ids") or []
        subclass_ids = [
            str(item).strip().upper()
            for item in (raw_ids if isinstance(raw_ids, list) else [])
            if str(item).strip()
        ]
        operation = str(dimensions.get("operation") or "READ_ONLY").upper()
        attempted = {str(item) for item in (attempted_capabilities or set())}
        requested = set(subclass_ids)
        specific = [
            profile
            for profile in self.profiles
            if "*" not in set(profile.objective_classes)
            and (set(profile.objective_classes) & requested)
        ]
        # A generic wildcard capability (the mock fixture runtime) must not stand
        # in for a class whose dedicated capability exists but is unconfigured:
        # that would hide a real missing-capability proposal behind a mock.
        pool = specific if specific else [
            profile for profile in self.profiles if "*" in set(profile.objective_classes)
        ]
        matching = []
        configured_matching = []
        missing = []
        avoided = []
        for profile in pool:
            matching.append(profile)
            if not profile.configured:
                missing.append(profile)
                continue
            configured_matching.append(profile)
        scored: list[dict[str, object]] = []
        for profile in configured_matching:
            if profile.capability_id in attempted:
                avoided.append(
                    {
                        "capability_id": profile.capability_id,
                        "reason": "already attempted for this scope; avoid redundant call",
                    }
                )
                continue
            classes = set(profile.objective_classes)
            relevance = 1.0 if classes & set(subclass_ids) else 0.5
            risk_penalty = {
                "READ_ONLY": 0.0,
                "STATE_CHANGING": 0.15,
                "EXTERNAL_EFFECT": 0.35,
            }.get(profile.risk, 0.2)
            trust_bonus = {
                TRUST_REVIEWED_LOCAL: 0.1,
                TRUST_SYNTHETIC: 0.02,
                TRUST_UNTRUSTED_EXTERNAL: -0.2,
            }.get(profile.trust, 0.0)
            score = round(
                relevance * 0.4
                + profile.reliability * 0.2
                + profile.evidence_quality * 0.2
                + (1.0 - profile.cost) * 0.1
                + trust_bonus
                - risk_penalty,
                4,
            )
            scored.append(
                {
                    **profile.as_dict(),
                    "score": score,
                    "relevance": relevance,
                    "risk_penalty": risk_penalty,
                    "requires_approval": (
                        operation == "STATE_CHANGING"
                        or profile.risk in {"STATE_CHANGING", "EXTERNAL_EFFECT"}
                    ),
                    "rationale": (
                        f"relevance={relevance:.2f}; reliability={profile.reliability:.2f}; "
                        f"evidence={profile.evidence_quality:.2f}; cost={profile.cost:.2f}; "
                        f"risk={profile.risk}; trust={profile.trust}"
                    ),
                }
            )
        scored.sort(key=lambda item: (-float(item["score"]), str(item["capability_id"])))
        selected = scored[0] if scored else None
        proposal = None
        if selected is None:
            proposed = sorted(
                {
                    "capability for " + (", ".join(subclass_ids) or "unspecified class")
                }
            )
            proposal = {
                "proposal_type": "CAPABILITY_IMPROVEMENT",
                "proposed_capability": proposed[0],
                "requested_subclasses": subclass_ids,
                "reason": (
                    "no configured capability matches the claim scope"
                    if not missing
                    else "matching capability is present but not configured"
                ),
                "missing_profiles": [item.as_dict() for item in missing],
                "avoided_redundant": avoided,
                "governance": (
                    "A missing capability requires explicit design, safety review "
                    "and enforcement tests before implementation; selection never "
                    "authorizes execution."
                ),
            }
            if engagement_id and self.store is not None:
                try:
                    record = getattr(self.store, "record_event", None)
                    if callable(record):
                        record(
                            str(engagement_id),
                            "CAPABILITY_IMPROVEMENT_PROPOSED",
                            {
                                "requested_subclasses": subclass_ids,
                                "proposed_capability": proposed[0],
                                "reason": proposal["reason"],
                                "missing_profiles": [
                                    item.capability_id for item in missing
                                ],
                            },
                        )
                except Exception:
                    pass
        decision = {
            "engagement_id": engagement_id,
            "subclass_ids": subclass_ids,
            "operation": operation,
            "objective": objective,
            "selected": selected,
            "alternatives": scored[1:],
            "missing_capabilities": [item.as_dict() for item in missing],
            "avoided_redundant": avoided,
            "improvement_proposal": proposal,
            "environment": self.environment_summary(),
            "authorization": "ADVISORY_ONLY_SELECTION_DOES_NOT_GRANT_AUTHORITY",
        }
        if engagement_id and self.store is not None and selected is not None:
            try:
                record = getattr(self.store, "record_event", None)
                if callable(record):
                    record(
                        str(engagement_id),
                        "CAPABILITY_SELECTED",
                        {
                            "selected": selected["capability_id"],
                            "score": selected["score"],
                            "subclass_ids": subclass_ids,
                            "operation": operation,
                            "alternatives": [
                                item["capability_id"] for item in scored[1:]
                            ],
                            "avoided_redundant": [
                                item["capability_id"] for item in avoided
                            ],
                        },
                    )
            except Exception:
                pass
        return decision


__all__ = [
    "CapabilityProfile",
    "CapabilityRouter",
    "TRUST_REVIEWED_LOCAL",
    "TRUST_SYNTHETIC",
    "TRUST_UNTRUSTED_EXTERNAL",
    "default_execution_capabilities",
]
