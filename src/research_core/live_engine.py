"""Methodology-driven live read-only engine for Zetsu.

This is Zetsu's own live engine, built to sit on the existing architecture rather
than beside it. It schedules the 22-phase methodology over Zetsu's real engines:

* discovery/planning is the existing orchestrator pipeline using the configured
  live recon engine;
* each applicable phase calls ``MockOrchestrator.run_live_class_sweep`` with a
  phase filter, which runs the live-class attempt service, policy gateway,
  single-use permits, read-only transport, evidence store, deterministic
  verifier, critic and review-panel-gated reporting;
* phases with no Zetsu subclass or no live-enabled class receive an explicit
  disposition instead of being silently skipped;
* every phase boundary publishes an event so the dashboard live stream and audit
  log show the engine's progress.

It is **read-only** and preserves every existing boundary:

* refuses while ``LIVE_TRANSPORT_ENABLED`` is False;
* refuses an inactive/kill-switched or unapproved Engagement;
* refuses a mock execution engine;
* refuses a non-ACTIVE Engagement unless the caller passes ``resume=True``;
* every class probe still goes through the policy gateway, scope validation,
  permit issue and read-only GET/HEAD transport semantics. State-changing live
  operations are explicit single requests through ``zetsu live request`` with
  researcher approval; this engine never self-approves a state change.

The engine is intentionally deterministic and registry-driven. It does not
import Xalgorix code or its Go agent loop; it adopts the structural ideas that
fit Zetsu (phase obligations/dispositions, budgets, phase telemetry, resume by
not replaying attempted hypotheses) and leaves external tools and exploit
re-execution to the separate safety review they require.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from research_core.domain import EngagementState
from research_core.assessment_phases import (
    PHASE_BY_NUMBER,
    PHASES,
    phase_live_subclasses,
)
from research_core.store import Store


class LiveEngineRefused(RuntimeError):
    """Raised before the engine starts when a boundary is not satisfied."""


@dataclass(frozen=True)
class PhaseOutcome:
    number: int
    name: str
    status: str
    selected: int = 0
    executed: int = 0
    findings: int = 0
    reports: int = 0
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "phase": self.number,
            "name": self.name,
            "status": self.status,
            "selected": self.selected,
            "executed": self.executed,
            "findings": self.findings,
            "reports": self.reports,
            "reason": self.reason,
        }


def normalize_phase_selection(value: object) -> tuple[int, ...]:
    """Parse a phase selection from a comma string or an iterable of integers.

    An empty selection means the full 22-phase methodology, never "no phases".
    Unknown or malformed ids are refused rather than silently dropped.
    """
    if value is None:
        return ()
    if isinstance(value, str):
        parts = [part.strip() for part in value.split(",") if part.strip()]
    elif isinstance(value, Iterable):
        parts = [part for part in value if str(part).strip() != ""]
    else:
        raise ValueError("Phase selection must be an iterable or comma string")
    numbers: set[int] = set()
    for part in parts:
        try:
            number = int(part)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"Phase must be an integer between 1 and 22: {part!r}"
            ) from exc
        if number < 1 or number > len(PHASES):
            raise ValueError(f"Phase must be between 1 and {len(PHASES)}: {number}")
        numbers.add(number)
    return tuple(sorted(numbers))


class MethodologyLiveEngine:
    """Runs the methodology over the orchestrator's live engines."""

    def __init__(self, store: Store, orchestrator: object) -> None:
        self.store = store
        self.orchestrator = orchestrator

    def _emit(self, engagement_id: str, event_type: str, payload: dict[str, Any]) -> None:
        self.store.publish_event(
            engagement_id,
            event_type=event_type,
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload=payload,
        )

    def run(
        self,
        engagement_id: str,
        *,
        phases: object = (),
        plan: bool = True,
        feature_id: str | None = None,
        draft_reports: bool = False,
        max_per_feature: int = 42,
        max_hypotheses: int = 100,
        resume: bool = False,
    ) -> dict[str, Any]:
        from research_core import live_transport
        from research_core.execution import _runtime_is_mock

        if not bool(getattr(live_transport, "LIVE_TRANSPORT_ENABLED", False)):
            raise LiveEngineRefused(
                "LIVE_TRANSPORT_ENABLED is False in source; the live engine is closed."
            )
        for name, value in (
            ("max_per_feature", max_per_feature),
            ("max_hypotheses", max_hypotheses),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} must be an integer")
            if value < 0:
                raise ValueError(f"{name} must not be negative")
        selection = normalize_phase_selection(phases)
        selected = selection or tuple(range(1, len(PHASES) + 1))
        if self.store.is_global_kill_switch_active():
            raise LiveEngineRefused(
                "The global kill switch is active; the live engine will not start."
            )
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise LiveEngineRefused("The Engagement does not exist.")
        if not engagement.policy_approved:
            raise LiveEngineRefused(
                "The Engagement policy is not approved; live work is refused."
            )
        resumed = False
        if engagement.state is not EngagementState.ACTIVE:
            if resume and engagement.state in {
                EngagementState.PAUSED,
                EngagementState.AWAITING_RESEARCHER,
            }:
                self.store.resume_engagement(
                    engagement_id,
                    reason="live engine: explicit resume approval",
                )
                resumed = True
            else:
                raise LiveEngineRefused(
                    "The Engagement is not ACTIVE; pass resume=True to continue a "
                    "paused or awaiting Engagement."
                )
        runtime = getattr(
            getattr(self.orchestrator, "execution_engine", None), "runtime", None
        )
        if runtime is None or _runtime_is_mock(runtime):
            raise LiveEngineRefused(
                "A live (non-mock) execution engine is required to run the live engine."
            )
        self._emit(
            engagement_id,
            "LIVE_ENGINE_STARTED",
            {
                "phases": list(selected),
                "max_per_feature": int(max_per_feature),
                "max_hypotheses": int(max_hypotheses),
                "draft_reports": bool(draft_reports),
                "read_only": True,
            },
        )

        if plan:
            # Discovery and hypothesis planning use the orchestrator's configured
            # live recon engine; the pipeline stops at the execution boundary and
            # awaits researcher direction, so resume explicitly for the sweeps.
            try:
                self.orchestrator.run_mock_engagement(engagement_id)
                current = self.store.get_engagement(engagement_id)
                if current is not None and current.state is not EngagementState.ACTIVE:
                    self.store.resume_engagement(
                        engagement_id,
                        reason="live engine: continue after discovery/planning pass",
                    )
                    resumed = True
                    self._emit(
                        engagement_id,
                        "LIVE_ENGINE_RESUMED",
                        {
                            "reason": "continue after discovery/planning pass",
                            "read_only": True,
                        },
                    )
            except Exception as exc:  # noqa: BLE001 - emit a terminal event first
                self._emit_terminal(
                    engagement_id,
                    status="STOPPED",
                    reason=f"PLAN_FAILED:{type(exc).__name__}",
                    phases=0,
                )
                raise

        outcomes: list[PhaseOutcome] = []
        findings: list[Any] = []
        reports: list[Any] = []
        skipped: list[Any] = []
        remaining = int(max_hypotheses)
        stop_reason = ""
        budget_exhausted = False
        budget_overrun = False
        pending_cross: list[int] = []

        for number in selected:
            phase = PHASE_BY_NUMBER[number]
            if self.store.is_global_kill_switch_active():
                outcomes.append(
                    PhaseOutcome(
                        number,
                        phase.name,
                        "STOPPED",
                        reason="Global kill switch became active.",
                    )
                )
                stop_reason = "KILL_SWITCH"
                break
            if number in {20, 21, 22}:
                # Cross-cutting phases are resolved after the sweeps with the
                # evidence of what actually ran.
                pending_cross.append(number)
                continue
            if not phase.subclasses:
                outcomes.append(
                    PhaseOutcome(
                        number,
                        phase.name,
                        "SKIPPED",
                        reason="No Zetsu subclass is mapped to this phase.",
                    )
                )
                continue
            if not phase_live_subclasses(phase):
                outcomes.append(
                    PhaseOutcome(
                        number,
                        phase.name,
                        "SKIPPED",
                        reason=(
                            "No live-enabled class in this phase "
                            "(mock-only classes)."
                        ),
                    )
                )
                continue
            if remaining <= 0:
                budget_exhausted = True
                outcomes.append(
                    PhaseOutcome(
                        number,
                        phase.name,
                        "SKIPPED",
                        reason="Hypothesis budget exhausted.",
                    )
                )
                continue

            granted = remaining
            self._emit(
                engagement_id,
                "LIVE_ENGINE_PHASE_STARTED",
                {
                    "phase": number,
                    "name": phase.name,
                    "granted_budget": granted,
                    "remaining_budget": remaining,
                },
            )
            try:
                sweep = self.orchestrator.run_live_class_sweep(
                    engagement_id,
                    feature_id=feature_id,
                    draft_reports=bool(draft_reports),
                    max_per_feature=int(max_per_feature),
                    max_hypotheses=granted,
                    phases=(number,),
                )
            except Exception as exc:  # noqa: BLE001 - record and emit terminal event
                outcome = PhaseOutcome(
                    number,
                    phase.name,
                    "FAILED",
                    reason=f"EXCEPTION:{type(exc).__name__}",
                )
                outcomes.append(outcome)
                stop_reason = stop_reason or "EXCEPTION"
                self._emit(
                    engagement_id,
                    "LIVE_ENGINE_PHASE_COMPLETED",
                    {
                        "phase": number,
                        "name": phase.name,
                        "status": outcome.status,
                        "reason": outcome.reason,
                        "granted_budget": granted,
                        "remaining_budget": remaining,
                    },
                )
                break
            if not isinstance(sweep, dict):
                outcome = PhaseOutcome(
                    number,
                    phase.name,
                    "FAILED",
                    reason="INVALID_SWEEP_RESULT",
                )
                outcomes.append(outcome)
                stop_reason = stop_reason or "FAILED"
                self._emit(
                    engagement_id,
                    "LIVE_ENGINE_PHASE_COMPLETED",
                    {
                        "phase": number,
                        "name": phase.name,
                        "status": outcome.status,
                        "reason": outcome.reason,
                        "granted_budget": granted,
                        "remaining_budget": remaining,
                    },
                )
                break
            status = str(sweep.get("status") or "")
            phase_findings = list(sweep.get("findings") or [])
            phase_reports = list(sweep.get("reports") or [])
            skipped.extend(list(sweep.get("skipped") or []))

            def _metric(key: str) -> int:
                try:
                    return int(sweep.get(key) or 0)
                except (TypeError, ValueError):
                    return 0

            if status == "COMPLETED":
                used = _metric("selected")
                if used > granted:
                    budget_overrun = True
                remaining = max(0, remaining - used)
                findings.extend(phase_findings)
                reports.extend(phase_reports)
                outcome = PhaseOutcome(
                    number,
                    phase.name,
                    "COMPLETED",
                    selected=used,
                    executed=_metric("executed"),
                    findings=len(phase_findings),
                    reports=len(phase_reports),
                    reason=(
                        ""
                        if used
                        else "No eligible unattempted live hypothesis in this phase."
                    ),
                )
            elif status == "REFUSED":
                outcome = PhaseOutcome(
                    number,
                    phase.name,
                    "BLOCKED",
                    reason=str(sweep.get("reason") or "sweep refused"),
                )
                stop_reason = stop_reason or "REFUSED"
            else:
                outcome = PhaseOutcome(
                    number,
                    phase.name,
                    "FAILED",
                    reason=status or "unknown sweep status",
                )
                stop_reason = stop_reason or "FAILED"
            outcomes.append(outcome)
            self._emit(
                engagement_id,
                "LIVE_ENGINE_PHASE_COMPLETED",
                {
                    "phase": number,
                    "name": phase.name,
                    "status": outcome.status,
                    "selected": outcome.selected,
                    "executed": outcome.executed,
                    "findings": outcome.findings,
                    "reports": outcome.reports,
                    "reason": outcome.reason,
                    "granted_budget": granted,
                    "remaining_budget": remaining,
                },
            )
            if outcome.status in {"BLOCKED", "FAILED"}:
                break

        outcome_by_phase = {item.number: item for item in outcomes}
        # Only sweep phases (1-19) execute hypotheses; phases 20-22 are
        # cross-cutting. Restrict explicitly so a later phase cannot mark
        # verification complete on its own.
        sweep_executed = sum(
            item.executed for item in outcomes if item.number < 20
        )
        for number in selected:
            if number in outcome_by_phase:
                continue
            phase = PHASE_BY_NUMBER[number]
            if stop_reason:
                outcome_by_phase[number] = PhaseOutcome(
                    number,
                    phase.name,
                    "STOPPED",
                    reason="Engine stopped before this phase.",
                )
            elif number == 21:
                outcome_by_phase[number] = PhaseOutcome(
                    number,
                    phase.name,
                    "DEFERRED",
                    reason=(
                        "Researcher-directed novel discovery; not automated "
                        "by the read-only live engine."
                    ),
                )
            elif number == 20:
                if sweep_executed > 0:
                    outcome_by_phase[number] = PhaseOutcome(
                        number,
                        phase.name,
                        "COMPLETED",
                        reason=(
                            "Verification ran inline for findings produced by "
                            "the phase sweeps."
                        ),
                    )
                else:
                    outcome_by_phase[number] = PhaseOutcome(
                        number,
                        phase.name,
                        "SKIPPED",
                        reason=(
                            "No sweep executed in this run; verification is "
                            "inline and had nothing to verify."
                        ),
                    )
            elif number == 22:
                if reports:
                    outcome_by_phase[number] = PhaseOutcome(
                        number,
                        phase.name,
                        "COMPLETED",
                        reports=len(reports),
                        reason="Reports were drafted inline after verification.",
                    )
                else:
                    outcome_by_phase[number] = PhaseOutcome(
                        number,
                        phase.name,
                        "SKIPPED",
                        reason=(
                            "Draft reports were not requested."
                            if not draft_reports
                            else "No verified finding reached report drafting."
                        ),
                    )
        outcomes = [
            outcome_by_phase[number] for number in selected if number in outcome_by_phase
        ]

        status = "STOPPED" if stop_reason else "COMPLETED"
        top_reason = stop_reason
        if not top_reason and budget_exhausted:
            top_reason = "BUDGET_EXHAUSTED"
        result: dict[str, Any] = {
            "status": status,
            "reason": top_reason,
            "engagement_id": engagement_id,
            "phases": [outcome.to_dict() for outcome in outcomes],
            "selected": sum(outcome.selected for outcome in outcomes),
            "executed": sum(outcome.executed for outcome in outcomes),
            "findings": findings,
            "reports": reports,
            "skipped": skipped,
            "budget": {
                "max_hypotheses": int(max_hypotheses),
                "used": int(max_hypotheses) - remaining,
                "remaining": remaining,
                "exhausted": budget_exhausted,
                "overrun": budget_overrun,
            },
            "resumed": resumed,
            "read_only": True,
        }
        self._emit_terminal(
            engagement_id,
            status=status,
            reason=top_reason,
            selected=result["selected"],
            executed=result["executed"],
            findings=len(findings),
            reports=len(reports),
            phases=len(outcomes),
        )
        return result

    def _emit_terminal(
        self,
        engagement_id: str,
        *,
        status: str,
        reason: str,
        selected: int = 0,
        executed: int = 0,
        findings: int = 0,
        reports: int = 0,
        phases: int = 0,
    ) -> None:
        self._emit(
            engagement_id,
            "LIVE_ENGINE_COMPLETED" if status == "COMPLETED" else "LIVE_ENGINE_STOPPED",
            {
                "status": status,
                "reason": reason,
                "selected": selected,
                "executed": executed,
                "findings": findings,
                "reports": reports,
                "phases": phases,
            },
        )


__all__ = [
    "LiveEngineRefused",
    "MethodologyLiveEngine",
    "PhaseOutcome",
    "normalize_phase_selection",
]
