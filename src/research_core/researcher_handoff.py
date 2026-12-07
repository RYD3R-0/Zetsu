"""Researcher handoff for the AWAITING_RESEARCHER state (RA40, STF02, OR04).

When the system has exhausted currently justified autonomous work it must stop,
preserve state, and explain itself. This service builds that handoff from
persisted records rather than from an agent's summary, so every statement is
traceable and nothing is invented.

The handoff deliberately separates:

- completed work (by lifecycle stage);
- attack-surface coverage (multi-dimensional, with visible gaps);
- findings by qualification state (not a single "confirmed" bucket);
- Leads, which stay useful even without a vulnerability;
- hypotheses by security conclusion *and* operational state;
- blockers and stop reasons;
- decisions that require the researcher;
- suggested next steps with the rationale behind each.

It never performs external operations, never changes state, and never treats an
unresolved or blocked item as disproven.
"""
from __future__ import annotations

import json
from typing import Any

from research_core.store import Store


_CONCLUDED = {"CONFIRMED", "DISPROVEN"}
_OPEN_LIFECYCLES = {
    "DRAFT",
    "NEEDS_CONTEXT",
    "READY_FOR_TESTING",
    "ACTIVE",
    "DEFERRED",
}


class ResearcherHandoffService:
    def __init__(
        self,
        store: Store,
        *,
        coverage: object | None = None,
        handoff: object | None = None,
    ):
        self.store = store
        self.coverage = coverage
        self.handoff = handoff

    def build(self, engagement_id: str) -> dict[str, Any]:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError("Engagement does not exist")

        program = self.store.get_program_for_engagement(engagement_id)
        assets = self.store.list_assets(engagement_id)
        applications = self.store.list_applications(engagement_id)
        features = self.store.list_features(engagement_id)
        investigations = self.store.list_feature_investigations(engagement_id)
        hypotheses = self.store.list_hypotheses(engagement_id)
        attempts = self.store.list_test_attempts(engagement_id)
        findings = self.store.list_findings(engagement_id)
        leads = self.store.list_leads(engagement_id)
        reports = self.store.list_reports(engagement_id)
        evidence = self.store.list_evidence(engagement_id)
        approvals = [
            item
            for item in self.store.list_approvals(engagement_id)
            if str(item.get("state")) == "PENDING"
        ]
        tasks = self.store.list_agent_tasks(engagement_id)
        reviews = [
            item
            for investigation in investigations
            for item in self.store.list_feature_review_records(
                str(investigation["investigation_id"])
            )
        ] if hasattr(self.store, "list_feature_review_records") else []
        open_objections = [
            objection
            for finding in findings
            for objection in self.store.list_critic_objections(
                str(finding["finding_id"])
            )
            if str(objection.get("status")) == "OPEN"
        ]

        confirmed = [
            item for item in hypotheses if str(item["conclusion"]) == "CONFIRMED"
        ]
        disproven = [
            item for item in hypotheses if str(item["conclusion"]) == "DISPROVEN"
        ]
        unresolved = [
            item for item in hypotheses if str(item["conclusion"]) == "UNRESOLVED"
        ]
        context_blocked = [
            item
            for item in hypotheses
            if str(item["lifecycle"]) == "NEEDS_CONTEXT"
        ]
        blocked = [
            item for item in hypotheses if str(item["lifecycle"]) == "BLOCKED"
        ]
        deferred = [
            item for item in hypotheses if str(item["lifecycle"]) == "DEFERRED"
        ]

        return {
            "engagement": {
                "engagement_id": engagement.engagement_id,
                "name": engagement.name,
                "state": engagement.state.value,
                "policy_version": engagement.policy_version,
                "policy_approved": engagement.policy_approved,
            },
            "program": program,
            "stop_reason": self._stop_reason(
                engagement.state.value,
                self._awaiting_reason(engagement_id),
                self._stop_basis(engagement_id),
            ),
            "stop_evidence": self._awaiting_evidence(engagement_id),
            "completed_work": {
                "program_onboarding": program is not None,
                "recon": bool(assets or applications),
                "application_map": bool(applications),
                "feature_models": len(features),
                "feature_investigations": len(investigations),
                "feature_reviews": len(reviews),
                "test_plans": len(self.store.list_test_plans(engagement_id)),
                "test_attempts": len(attempts),
                "verified_findings": len(
                    [item for item in findings if self._qualified(item)]
                ),
                "draft_reports": len(reports),
            },
            "attack_surface": {
                "assets": [
                    {
                        "asset_id": str(item["asset_id"]),
                        "kind": item.get("kind"),
                        "origin": item.get("origin"),
                        "scope_status": item.get("scope_status"),
                        "eligibility": item.get("eligibility"),
                        "source_reference": item.get("source_reference"),
                    }
                    for item in assets
                ],
                "applications": [
                    {
                        "application_id": str(item["application_id"]),
                        "name": item.get("name"),
                        "technology": item.get("technology"),
                    }
                    for item in applications
                ],
                "features": len(features),
                "coverage": self._coverage(engagement_id),
            },
            "findings": {
                "confirmed_hypotheses": [
                    self._hypothesis_ref(item) for item in confirmed
                ],
                "disproven_hypotheses": [
                    self._hypothesis_ref(item) for item in disproven
                ],
                "unresolved_hypotheses": [
                    self._hypothesis_ref(item) for item in unresolved
                ],
                "context_blocked": [
                    self._hypothesis_ref(item) for item in context_blocked
                ],
                "operationally_blocked": [
                    self._hypothesis_ref(item) for item in blocked
                ],
                "deferred": [self._hypothesis_ref(item) for item in deferred],
                "qualified_findings": [
                    self._finding_ref(item)
                    for item in findings
                    if self._qualified(item)
                ],
                "open_approvals": [
                    {
                        "approval_id": str(item["approval_id"]),
                        "state": item.get("state"),
                        "operation_id": item.get("operation_id"),
                    }
                    for item in approvals
                ],
                "open_critic_objections": len(open_objections),
            },
            "leads": [
                {
                    "lead_id": str(item["lead_id"]),
                    "category": item.get("category"),
                    "status": item.get("lead_lifecycle"),
                    "summary": item.get("title"),
                    "evidence_ids": self._json_list(item.get("evidence_ids_json")),
                }
                for item in leads
            ],            "evidence": {
                "count": len(evidence),
                "references": [
                    {
                        "evidence_id": str(item["evidence_id"]),
                        "evidence_type": item.get("evidence_type"),
                        "sha256": item.get("sha256"),
                    }
                    for item in evidence[:50]
                ],
                "truncated": len(evidence) > 50,
            },
            "blockers": self._blockers(tasks, approvals, open_objections),
            "requires_researcher": self._decisions(
                approvals=approvals,
                context_blocked=context_blocked,
                open_objections=open_objections,
                reports=reports,
            ),
            "suggested_next_steps": self._suggestions(
                context_blocked=context_blocked,
                unresolved=unresolved,
                leads=leads,
                approvals=approvals,
                open_objections=open_objections,
                reports=reports,
            ),
            "counts": {
                "assets": len(assets),
                "applications": len(applications),
                "features": len(features),
                "investigations": len(investigations),
                "hypotheses": len(hypotheses),
                "confirmed": len(confirmed),
                "disproven": len(disproven),
                "unresolved": len(unresolved),
                "leads": len(leads),
                "evidence": len(evidence),
                "findings": len(findings),
                "reports": len(reports),
            },
            "note": (
                "Built from persisted records only. Unresolved is not disproven; "
                "ready-to-close is not proof that no vulnerability exists."
            ),
        }

    # --- helpers ------------------------------------------------------------

    @staticmethod
    def _json_list(value: object) -> list[str]:
        if value is None:
            return []
        if isinstance(value, list):
            return [str(item) for item in value]
        try:
            parsed = json.loads(str(value))
        except (TypeError, ValueError):
            return []
        return [str(item) for item in parsed] if isinstance(parsed, list) else []

    def _awaiting_reason(self, engagement_id: str) -> str | None:
        """Return the recorded reason for the current lifecycle state."""
        try:
            events = self.store.list_events(engagement_id)
        except Exception:
            return None
        latest = None
        for item in events:
            if str(item.get("event_type")) != "ENGAGEMENT_LIFECYCLE_CHANGED":
                continue
            try:
                details = json.loads(str(item.get("details_json") or "{}"))
            except (TypeError, ValueError):
                continue
            if str(details.get("to")) == "AWAITING_RESEARCHER":
                latest = details
        if latest is None:
            return None
        reason = latest.get("reason")
        return str(reason) if reason else None

    def _stop_basis(self, engagement_id: str) -> str | None:
        """Return the structured stop basis recorded at the transition."""
        try:
            events = self.store.list_events(engagement_id)
        except Exception:
            return None
        basis = None
        for item in events:
            if str(item.get("event_type")) != "AWAITING_RESEARCHER_BASIS":
                continue
            try:
                details = json.loads(str(item.get("details_json") or "{}"))
            except (TypeError, ValueError):
                continue
            value = details.get("stop_basis")
            if value:
                basis = str(value)
        return basis

    def _awaiting_evidence(self, engagement_id: str) -> dict[str, Any]:
        """Expose whether the stop is scheduler-derived or explicitly directed."""
        reason = self._awaiting_reason(engagement_id)
        basis = self._stop_basis(engagement_id)
        if basis is None:
            return {
                "recorded": reason is not None,
                "basis": "UNRECORDED",
                "reason": reason,
            }
        return {"recorded": True, "basis": basis, "reason": reason}

    def _qualified(self, finding: dict) -> bool:
        """A finding counts only if its label *and* its verification agree.

        The label alone is not proof: a record can carry ``REPORTABLE`` while its
        verification is missing or negative. Qualification requires the stored
        verification to be ``VERIFIED`` with the approved deterministic
        provenance.
        """
        if str(finding.get("qualification") or "").upper() not in {
            "REPORTABLE",
            "QUALIFIED",
            "READY_FOR_REPORT",
        }:
            return False
        finding_id = str(finding.get("finding_id") or "")
        if not finding_id or not hasattr(self.store, "list_verifications"):
            return False
        verifications = self.store.list_verifications(finding_id)
        if not verifications:
            return False
        latest = verifications[-1]
        return (
            str(latest.get("outcome")) == "VERIFIED"
            and str(latest.get("verifier_kind")) == "DETERMINISTIC_ENGINE"
            and str(latest.get("provider")) == "local-verification-engine"
            and str(latest.get("guarantee")) == "DETERMINISTIC_VALIDATION"
        )

    @staticmethod
    def _hypothesis_ref(item: dict) -> dict[str, Any]:
        return {
            "hypothesis_id": str(item["hypothesis_id"]),
            "title": item.get("title"),
            "mode": item.get("mode"),
            "lifecycle": item.get("lifecycle"),
            "conclusion": item.get("conclusion"),
            "version": item.get("version"),
        }

    @staticmethod
    def _finding_ref(item: dict) -> dict[str, Any]:
        return {
            "finding_id": str(item["finding_id"]),
            "title": item.get("title"),
            "qualification": item.get("qualification"),
            "vulnerability_class": item.get("vulnerability_class"),
        }

    @staticmethod
    def _stop_reason(state: str, reason: str | None = None, basis: str | None = None) -> str:
        if state != "AWAITING_RESEARCHER":
            return f"Engagement is {state}; autonomous work is not running."
        if basis == "SCHEDULER_EXHAUSTION":
            return (
                "No further justified autonomous work remains. State, Evidence, "
                "Leads, and unresolved questions are preserved."
            )
        if basis == "BOUNDED_COMPLETION":
            return (
                "A bounded campaign or pass completed normally. This is not proof "
                "that all autonomous opportunities are exhausted."
            )
        if basis == "RESEARCHER_REQUEST":
            return "Awaiting researcher by explicit request."
        if basis == "POLICY_BLOCK":
            return "Work stopped because policy or scope blocks further action."
        if basis == "APPROVAL_REQUIRED":
            return "Work is waiting on a researcher approval."
        if basis == "RESOURCE_EXHAUSTED":
            return "Work stopped because a configured budget or runtime limit was reached."
        if basis == "EXECUTION_FAILURE":
            return "Work stopped because a provider or runtime failure prevented progress."
        if not reason or not reason.strip():
            return (
                "Awaiting researcher. No stop basis or reason was recorded, so "
                "exhaustion is not claimed."
            )
        return (
            "Awaiting researcher. The recorded stop basis is unknown, so "
            f"exhaustion is not claimed. Recorded reason: {reason.strip()}"
        )

    def _coverage(self, engagement_id: str) -> dict[str, Any]:
        if self.coverage is not None and hasattr(self.coverage, "list_vectors"):
            vectors = self.coverage.list_vectors()
            tested = [
                item
                for item in vectors
                if str(
                    (item.get("vector") or {}).get("positive_verification_supported")
                )
                in {"MOCK_TESTED", "INTEGRATION_TESTED"}
            ]
            return {
                "dimension": "capability_subclasses",
                "total": len(vectors),
                "tested": len(tested),
                "note": (
                    "Capability coverage is not attack-surface coverage; "
                    "percentages are not a completion claim."
                ),
            }
        return {"available": False}

    def _blockers(
        self,
        tasks: list[dict],
        approvals: list[dict],
        objections: list[dict],
    ) -> list[dict[str, Any]]:
        blockers: list[dict[str, Any]] = []
        for task in tasks:
            if str(task.get("state")) in {"BLOCKED", "FAILED"}:
                blockers.append(
                    {
                        "kind": "agent_task",
                        "reference": str(task.get("task_id")),
                        "state": task.get("state"),
                        "reason": task.get("output_json"),
                    }
                )
        for approval in approvals:
            blockers.append(
                {
                    "kind": "approval",
                    "reference": str(approval.get("approval_id")),
                    "state": approval.get("state"),
                    "reason": "Operation requires researcher approval",
                }
            )
        for objection in objections:
            blockers.append(
                {
                    "kind": "critic_objection",
                    "reference": str(objection.get("objection_id")),
                    "state": objection.get("status"),
                    "reason": objection.get("reason"),
                }
            )
        return blockers

    @staticmethod
    def _decisions(
        *,
        approvals: list[dict],
        context_blocked: list[dict],
        open_objections: list[dict],
        reports: list[dict],
    ) -> list[dict[str, Any]]:
        decisions: list[dict[str, Any]] = []
        if approvals:
            decisions.append(
                {
                    "decision": "APPROVE_OR_REJECT_OPERATION",
                    "count": len(approvals),
                    "why": "Sensitive operations are held by policy.",
                }
            )
        if context_blocked:
            decisions.append(
                {
                    "decision": "PROVIDE_TEST_CONTEXT",
                    "count": len(context_blocked),
                    "why": (
                        "Hypotheses are testable in principle but lack supported "
                        "roles, methods, accounts, or preconditions."
                    ),
                }
            )
        if open_objections:
            decisions.append(
                {
                    "decision": "RESOLVE_CRITIC_OBJECTIONS",
                    "count": len(open_objections),
                    "why": "Open objections block report readiness.",
                }
            )
        if reports:
            decisions.append(
                {
                    "decision": "REVIEW_REPORT_DRAFT",
                    "count": len(reports),
                    "why": "Drafts require researcher review before submission.",
                }
            )
        return decisions

    @staticmethod
    def _suggestions(
        *,
        context_blocked: list[dict],
        unresolved: list[dict],
        leads: list[dict],
        approvals: list[dict],
        open_objections: list[dict],
        reports: list[dict],
    ) -> list[dict[str, Any]]:
        suggestions: list[dict[str, Any]] = []
        if context_blocked:
            suggestions.append(
                {
                    "action": "Supply the missing roles, accounts, methods, or "
                    "preconditions for context-blocked hypotheses.",
                    "basis": "needs_context",
                    "count": len(context_blocked),
                }
            )
        if unresolved:
            suggestions.append(
                {
                    "action": "Direct a specific test or method for unresolved "
                    "hypotheses; they are not disproven.",
                    "basis": "unresolved_hypotheses",
                    "count": len(unresolved),
                }
            )
        if leads:
            suggestions.append(
                {
                    "action": "Prioritise a verified Lead for a new hypothesis.",
                    "basis": "leads",
                    "count": len(leads),
                }
            )
        if approvals:
            suggestions.append(
                {
                    "action": "Review pending approvals in the Approval Center.",
                    "basis": "pending_approvals",
                    "count": len(approvals),
                }
            )
        if open_objections:
            suggestions.append(
                {
                    "action": "Address Critic objections before reporting.",
                    "basis": "critic_objections",
                    "count": len(open_objections),
                }
            )
        if reports:
            suggestions.append(
                {
                    "action": "Review the draft report and its Evidence references.",
                    "basis": "report_drafts",
                    "count": len(reports),
                }
            )
        if not suggestions:
            suggestions.append(
                {
                    "action": (
                        "Provide a new objective, feature, hypothesis, Lead, "
                        "Evidence, or test method."
                    ),
                    "basis": "no_open_opportunity",
                    "count": 0,
                }
            )
        return suggestions


__all__ = ["ResearcherHandoffService"]
