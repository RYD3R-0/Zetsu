"""Assessment-phase overlay mapped onto Zetsu's own taxonomy.

This module is additive. Zetsu's original methodology lives in its sourced WSTG
playbooks and the methodology research service; those remain authoritative for
how a class is tested and are not modified or replaced here.

The phase names follow the public 22-phase web/API methodology (reconnaissance,
injection, access control, business logic, verification, report). The mapping to
Zetsu subclasses is Zetsu's own: a phase lists the taxonomy subclasses it
corresponds to, which of them are enabled live, and how much of the phase the
current Engagement has actually touched.

A phase with no mapped subclass is shown as unmapped rather than padded with a
neighbouring class. That is the difference between a coverage view and a
marketing page: nine phases of the common methodology have no Zetsu subclass yet,
and the page says so.
"""
from __future__ import annotations

from dataclasses import dataclass

from research_core.claim_integrity import LIVE_CLASS_SOURCES
from research_core.risk import finding_subclass
from research_core.store import Store


@dataclass(frozen=True)
class Phase:
    number: int
    key: str
    name: str
    objective: str
    subclasses: tuple[str, ...] = ()
    note: str = ""


PHASES: tuple[Phase, ...] = (
    Phase(1, "recon", "Reconnaissance",
          "Map the attack surface and exposed information.",
          ("MIS-01", "MIS-02", "MIS-05")),
    Phase(2, "manual", "Manual vulnerability discovery",
          "Reason about target-specific flows beyond class-specific probes.",
          note="Cross-cutting; no single Zetsu subclass."),
    Phase(3, "directories", "Directory and file discovery",
          "Find reachable paths and files outside the linked navigation.",
          ("SRF-03",)),
    Phase(4, "cors-cookies", "CORS and cookie analysis",
          "Check browser origin trust, header policy and cookie handling.",
          ("BRW-02", "BRW-03", "BRW-09", "MIS-04")),
    Phase(5, "auth", "Authentication and session testing",
          "Test identity, session, federation and request-forgery boundaries.",
          ("AUTH-01", "AUTH-02", "AUTH-03", "AUTH-04", "AUTH-05", "AUTH-06",
           "AUTH-07", "BRW-01", "MIS-06")),
    Phase(6, "injection", "Injection testing",
          "Test whether untrusted input changes syntax or markup semantics.",
          ("INJ-01", "INJ-02", "INJ-03", "INJ-04", "INJ-05", "INJ-06",
           "INJ-07", "INJ-08", "INJ-09", "INJ-10", "SRF-02")),
    Phase(7, "ssrf", "SSRF testing",
          "Test whether a server-side request can be redirected.",
          ("SRF-01",)),
    Phase(8, "access-control", "IDOR and broken access control",
          "Test object, function, tenant and property authorization boundaries.",
          ("AZ-01", "AZ-02", "AZ-03", "AZ-04", "AZ-05", "AZ-06")),
    Phase(9, "api", "API and GraphQL testing",
          "Check cross-interface authorization consistency and API inventory.",
          ("AZ-07",),
          "Zetsu has no GraphQL-specific subclass; AZ-07 covers cross-API "
          "authorization inconsistency."),
    Phase(10, "file", "File upload and retrieval testing",
          "Test upload handling, stored-file ownership and parser behaviour.",
          ("SRF-04", "SRF-05", "SRF-06")),
    Phase(11, "deserialization", "Deserialization and RCE",
          "Test whether serialized input is trusted across a boundary.",
          ("SRF-07",)),
    Phase(12, "business-logic", "Race conditions and business logic",
          "Test workflow ordering, economic values, replay and concurrency.",
          ("BL-01", "BL-02", "BL-03", "BL-04", "BL-05", "BL-06")),
    Phase(13, "subdomain-takeover", "Subdomain takeover",
          "Find dangling DNS or service bindings.",
          note="No Zetsu taxonomy subclass yet."),
    Phase(14, "open-redirect", "Open redirect testing",
          "Test whether an untrusted destination is followed or trusted.",
          ("BRW-04",)),
    Phase(15, "email", "Email security testing",
          "Check SPF/DKIM/DMARC and mail-driven flows.",
          note="No Zetsu taxonomy subclass yet."),
    Phase(16, "infrastructure", "Cloud and infrastructure",
          "Check storage, cache, host-header and protocol-boundary issues.",
          ("MIS-03", "MIS-07", "BRW-05", "BRW-06", "BRW-07", "BRW-08")),
    Phase(17, "websocket", "WebSocket testing",
          "Test realtime channel authorization and message handling.",
          note="No Zetsu taxonomy subclass yet."),
    Phase(18, "cms", "CMS-specific testing",
          "Check CMS components and known plugin exposure.",
          note="No Zetsu taxonomy subclass yet."),
    Phase(19, "content-spoofing", "Broken link hijacking and content spoofing",
          "Check abandoned links and untrusted content presentation.",
          note="No Zetsu taxonomy subclass yet."),
    Phase(20, "verification", "Exploit verification",
          "Independently re-test a candidate before it is reported.",
          note="Cross-cutting: deterministic verifier, critic and review panel."),
    Phase(21, "novel", "Novel vulnerability discovery",
          "Look beyond known classes for target-specific weaknesses.",
          note="Cross-cutting; composite hypotheses and researcher review."),
    Phase(22, "report", "Final report",
          "Draft the report for a verified finding after human review.",
          note="Cross-cutting: report readiness and review panel gate."),
)

SUBCLASS_PHASE: dict[str, int] = {
    subclass: phase.number
    for phase in PHASES
    for subclass in phase.subclasses
}
PHASE_BY_NUMBER = {phase.number: phase for phase in PHASES}
LIVE_SUBCLASSES: frozenset[str] = frozenset(LIVE_CLASS_SOURCES)


def phase_for_subclass(subclass_id: str) -> Phase | None:
    number = SUBCLASS_PHASE.get(str(subclass_id or "").strip().upper())
    return PHASE_BY_NUMBER.get(number) if number else None


def phase_live_subclasses(phase: Phase) -> tuple[str, ...]:
    return tuple(sub for sub in phase.subclasses if sub in LIVE_SUBCLASSES)


def hypothesis_subclass(hypothesis: dict[str, object]) -> str:
    """The subclass named by a hypothesis claim scope, if any."""
    import json

    try:
        scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
    except (TypeError, ValueError):
        return ""
    dimensions = scope.get("dimensions") if isinstance(scope, dict) else {}
    ids = dimensions.get("subclass_ids") if isinstance(dimensions, dict) else None
    if isinstance(ids, list) and ids:
        return str(ids[0]).strip().upper()
    return ""


def phase_progress(store: Store, engagement_id: str) -> dict[str, object]:
    """How much of each phase the Engagement has actually touched.

    Counts come only from persisted hypotheses, attempts and findings. A phase
    with hypotheses but no attempts is "touched", not "tested"; the page shows the
    counts rather than a single invented percentage.
    """
    phases = {
        phase.number: {
            "hypotheses": 0,
            "attempts": 0,
            "findings": 0,
            "confirmed": 0,
        }
        for phase in PHASES
    }
    hypotheses = store.list_hypotheses(engagement_id)
    by_id: dict[str, dict[str, object]] = {
        str(item["hypothesis_id"]): item for item in hypotheses
    }
    subclass_by_hypothesis = {
        hypothesis_id: hypothesis_subclass(item)
        for hypothesis_id, item in by_id.items()
    }
    for subclass in subclass_by_hypothesis.values():
        number = SUBCLASS_PHASE.get(subclass)
        if number:
            phases[number]["hypotheses"] += 1
    for attempt in store.list_test_attempts(engagement_id):
        hypothesis_id = str(attempt.get("hypothesis_id") or "")
        number = SUBCLASS_PHASE.get(
            subclass_by_hypothesis.get(hypothesis_id, "")
        )
        if number:
            phases[number]["attempts"] += 1
    for finding in store.list_findings(engagement_id):
        hypothesis = by_id.get(str(finding.get("hypothesis_id") or ""))
        subclass = finding_subclass(finding, hypothesis)
        number = SUBCLASS_PHASE.get(subclass)
        if not number:
            continue
        phases[number]["findings"] += 1
        if str(finding.get("qualification") or "") in {
            "CONFIRMED",
            "REPORTABLE",
        }:
            phases[number]["confirmed"] += 1
    active = sum(
        1
        for phase in PHASES
        if phase.subclasses
        and (
            phases[phase.number]["hypotheses"]
            or phases[phase.number]["attempts"]
            or phases[phase.number]["findings"]
        )
    )
    return {
        "phases": phases,
        "total_phases": len(PHASES),
        "mapped_phases": sum(1 for phase in PHASES if phase.subclasses),
        "live_phases": sum(1 for phase in PHASES if phase_live_subclasses(phase)),
        "active_phases": active,
        "active_mapped_phases": active,
        "total_subclasses": len(SUBCLASS_PHASE),
        "live_subclasses": sorted(LIVE_SUBCLASSES),
    }


__all__ = [
    "LIVE_SUBCLASSES",
    "PHASE_BY_NUMBER",
    "PHASES",
    "SUBCLASS_PHASE",
    "Phase",
    "hypothesis_subclass",
    "latest_engine_run",
    "phase_for_subclass",
    "phase_live_subclasses",
    "phase_progress",
]


def latest_engine_run(store: Store, engagement_id: str) -> dict[str, object] | None:
    """Summarise the most recent methodology live-engine run from its events.

    Derived only from persisted `LIVE_ENGINE_*` events: a run with a start event
    but no terminal event is reported as `INCOMPLETE` rather than as success.
    """
    import json

    events = [
        item
        for item in store.list_system_events(engagement_id)
        if str(item.get("event_type", "")).startswith("LIVE_ENGINE_")
    ]
    if not events:
        return None
    start_index = -1
    for index, item in enumerate(events):
        if item.get("event_type") == "LIVE_ENGINE_STARTED":
            start_index = index
    # No STARTED in the retained events: treat them as one incomplete run rather
    # than borrowing a boundary from events that may be older or truncated.
    run_events = events[start_index:] if start_index >= 0 else events

    def _payload(item: dict[str, object]) -> dict[str, object]:
        try:
            value = json.loads(str(item.get("payload_json") or "{}"))
        except (TypeError, ValueError):
            return {}
        return value if isinstance(value, dict) else {}

    def _count(payload: dict[str, object], key: str) -> int | None:
        value = payload.get(key)
        if value is None or value == "":
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    terminal = next(
        (
            item
            for item in reversed(run_events)
            if item.get("event_type")
            in {"LIVE_ENGINE_COMPLETED", "LIVE_ENGINE_STOPPED"}
        ),
        None,
    )
    started = next(
        (item for item in run_events if item.get("event_type") == "LIVE_ENGINE_STARTED"),
        None,
    )
    phase_outcomes: dict[int, dict[str, object]] = {}
    for item in run_events:
        if item.get("event_type") != "LIVE_ENGINE_PHASE_COMPLETED":
            continue
        payload = _payload(item)
        try:
            number = int(str(payload.get("phase", "")).strip())
        except (TypeError, ValueError):
            continue
        phase_outcomes[number] = payload
    terminal_payload = _payload(terminal) if terminal is not None else {}
    started_payload = _payload(started) if started is not None else {}
    if terminal is not None:
        status = str(terminal_payload.get("status") or "").strip() or "INCOMPLETE"
    else:
        status = "INCOMPLETE"
    return {
        "status": status,
        "reason": str(terminal_payload.get("reason") or ""),
        "selected": _count(terminal_payload, "selected"),
        "executed": _count(terminal_payload, "executed"),
        "findings": _count(terminal_payload, "findings"),
        "reports": _count(terminal_payload, "reports"),
        "phases": _count(terminal_payload, "phases"),
        "occurred_at": (
            str(terminal.get("occurred_at") or "")
            if terminal is not None
            else str(run_events[-1].get("occurred_at") or "")
        ),
        "requested_phases": list(started_payload.get("phases") or []),
        "phase_outcomes": phase_outcomes,
    }
