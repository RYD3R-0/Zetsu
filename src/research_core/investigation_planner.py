"""Choose an investigation's next step from what its findings actually established.

D07's remaining gap was that the investigation state machine did not consume the
finding qualification. The investigation moved through UNDERSTOOD / INVESTIGATING /
READY_TO_CLOSE on its own schedule, while findings separately carried CANDIDATE /
CONFIRMED / REPORTABLE / UNRESOLVED. Nothing connected them, so an investigation
could be "ready to close" with a confirmed vulnerability still unreported, or
"investigating" when its findings had all been refuted.

This module closes that by deriving the next step from stored state. It is a
*planner*, not an actuator: it returns a recommendation with its reasoning, and
the caller decides. That separation matters because the investigation state is a
control state that other workflows branch on, so changing it must be explicit and
auditable rather than a side effect of reading.

The rules are deliberately conservative in one direction: nothing here can make an
investigation look more complete than its evidence allows. Only a *confirmed*
finding can justify `READY_TO_CLOSE`, and a refuted finding pulls the
investigation back to `INVESTIGATING` rather than letting it drift toward closing.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from research_core.store import Store

# Findings that mean "the claim was established". Only these can close an
# investigation, and only when nothing else is still open.
_CONFIRMING = frozenset({"CONFIRMED", "REPORTABLE"})

# Findings that mean confidence was lost. Any of these reopens work.
_REFUTING = frozenset({"NOT_EXPLOITABLE", "NOT_REPORTABLE", "UNRESOLVED"})


class NextStep(StrEnum):
    """What the investigation should do next, derived from its findings."""

    CONTINUE = "CONTINUE"
    REPORT = "REPORT"
    REINVESTIGATE = "REINVESTIGATE"
    CLOSE = "CLOSE"


@dataclass(frozen=True)
class InvestigationDecision:
    investigation_id: str
    next_step: NextStep
    recommended_state: str
    reasoning: str
    finding_counts: dict[str, int] = field(default_factory=dict)
    blocking_findings: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "next_step": self.next_step.value,
            "recommended_state": self.recommended_state,
            "reasoning": self.reasoning,
            "finding_counts": dict(self.finding_counts),
            "blocking_findings": list(self.blocking_findings),
        }


class InvestigationPlanner:
    """Derives the next investigation step from finding qualification.

    Deterministic: the same stored state always yields the same decision, so two
    runs cannot disagree and a reviewer can recompute it.
    """

    def __init__(self, store: Store):
        self.store = store

    def decide(self, investigation_id: str) -> InvestigationDecision:
        investigation = self._investigation(investigation_id)
        engagement_id = str(investigation["engagement_id"])

        # Findings that trace back to hypotheses belonging to this investigation.
        hypothesis_ids = {
            str(item["hypothesis_id"])
            for item in self.store.list_hypotheses(engagement_id)
            if str(item.get("investigation_id") or "") == investigation_id
        }
        findings = [
            item
            for item in self.store.list_findings(engagement_id)
            if str(item.get("hypothesis_id") or "") in hypothesis_ids
        ]
        counts: dict[str, int] = {}
        for finding in findings:
            qualification = str(finding["qualification"])
            counts[qualification] = counts.get(qualification, 0) + 1

        confirming = [
            f for f in findings if str(f["qualification"]) in _CONFIRMING
        ]
        refuting = [f for f in findings if str(f["qualification"]) in _REFUTING]
        pending = [
            f
            for f in findings
            if str(f["qualification"]) not in _CONFIRMING | _REFUTING
        ]

        # A confirmed finding that is not yet reportable is the clearest signal:
        # there is established work left to do, and closing would bury it.
        unreported = [
            f for f in confirming if str(f["qualification"]) != "REPORTABLE"
        ]
        if unreported:
            return InvestigationDecision(
                investigation_id=investigation_id,
                next_step=NextStep.REPORT,
                recommended_state="INVESTIGATING",
                reasoning=(
                    f"{len(unreported)} confirmed finding(s) are not yet reportable. "
                    "The investigation should finish that work before closing; "
                    "closing now would strand established results."
                ),
                finding_counts=counts,
                blocking_findings=tuple(str(f["finding_id"]) for f in unreported),
            )

        # A refuted finding means the model was wrong. Reopening is the honest
        # response; drifting toward closure would preserve a false conclusion.
        if refuting and not confirming:
            return InvestigationDecision(
                investigation_id=investigation_id,
                next_step=NextStep.REINVESTIGATE,
                recommended_state="REOPENED",
                reasoning=(
                    f"{len(refuting)} finding(s) lost confidence and none was "
                    "confirmed. The feature model should be revisited rather than "
                    "the investigation closed."
                ),
                finding_counts=counts,
                blocking_findings=tuple(str(f["finding_id"]) for f in refuting),
            )

        # Nothing established yet and nothing refuted: keep working.
        if pending and not confirming:
            return InvestigationDecision(
                investigation_id=investigation_id,
                next_step=NextStep.CONTINUE,
                recommended_state="INVESTIGATING",
                reasoning=(
                    f"{len(pending)} finding(s) remain unqualified. No conclusion is "
                    "established yet, so the investigation continues."
                ),
                finding_counts=counts,
                blocking_findings=tuple(str(f["finding_id"]) for f in pending),
            )

        # Everything that exists is reportable, and nothing is pending.
        if confirming and not pending:
            return InvestigationDecision(
                investigation_id=investigation_id,
                next_step=NextStep.CLOSE,
                recommended_state="READY_TO_CLOSE",
                reasoning=(
                    f"All {len(confirming)} finding(s) are reportable and no finding "
                    "is unqualified or refuted."
                ),
                finding_counts=counts,
            )

        return InvestigationDecision(
            investigation_id=investigation_id,
            next_step=NextStep.CONTINUE,
            recommended_state="INVESTIGATING",
            reasoning=(
                "No finding has been produced for this investigation yet, so there "
                "is nothing to close on."
            ),
            finding_counts=counts,
        )

    def _investigation(self, investigation_id: str) -> dict[str, Any]:
        investigation = self.store.get_feature_investigation(investigation_id)
        if investigation is None:
            raise KeyError("Feature investigation does not exist")
        return investigation
