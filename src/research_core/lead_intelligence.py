"""Approved Lead Intelligence lifecycle.

Leads are observations. They are not Evidence and never become vulnerability
conclusions by themselves; every lifecycle transition requires valid ownership
and provenance, and vulnerability conclusions still follow the approved
verification workflow.
"""
from __future__ import annotations

import json

from research_core.store import EvidenceStore, Store


class LeadDenied(ValueError):
    pass


class LeadLifecycleService:
    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    def observation(
        self,
        engagement_id: str,
        *,
        title: str,
        fact: str,
        category: str,
        confidence: str,
        evidence_ids: list[str],
        future_use: str,
    ) -> dict[str, object]:
        self._validate_evidence(engagement_id, evidence_ids)
        return self.store.create_lead(
            engagement_id,
            title=title,
            fact=fact,
            category=category,
            confidence=confidence,
            evidence_ids=evidence_ids,
            future_use=future_use,
        )

    def verify(self, lead_id: str, *, rationale: str) -> dict[str, object]:
        lead = self.store.get_lead(lead_id)
        if lead is None:
            raise KeyError("Lead does not exist")
        self._validate_evidence(str(lead["engagement_id"]), self._evidence_ids(lead))
        return self.store.transition_lead_lifecycle(
            lead_id,
            to_state="VERIFIED_LEAD",
            related_id="",
            rationale=rationale,
        )

    def link_hypothesis(
        self, lead_id: str, hypothesis_id: str, *, rationale: str
    ) -> dict[str, object]:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        return self.store.transition_lead_lifecycle(
            lead_id,
            to_state="HYPOTHESIS",
            related_id=hypothesis_id,
            rationale=rationale,
        )

    def link_finding(
        self, lead_id: str, finding_id: str, *, rationale: str
    ) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        return self.store.transition_lead_lifecycle(
            lead_id,
            to_state="CONFIRMED_VULNERABILITY",
            related_id=finding_id,
            rationale=rationale,
        )

    def link_report(
        self, lead_id: str, report_id: str, *, rationale: str
    ) -> dict[str, object]:
        report = self.store.get_report(report_id)
        if report is None:
            raise KeyError("Report does not exist")
        return self.store.transition_lead_lifecycle(
            lead_id,
            to_state="REPORTABLE_FINDING",
            related_id=report_id,
            rationale=rationale,
        )

    def record_outcome(
        self,
        lead_id: str,
        *,
        to_state: str,
        rationale: str,
    ) -> dict[str, object]:
        if to_state not in {
            "NOT_VULNERABLE",
            "NOT_EXPLOITABLE",
            "NOT_REPORTABLE",
            "UNRESOLVED",
        }:
            raise ValueError("Unsupported non-reportable Lead outcome")
        return self.store.transition_lead_lifecycle(
            lead_id,
            to_state=to_state,
            related_id="",
            rationale=rationale,
        )

    def history(self, lead_id: str) -> list[dict[str, object]]:
        return self.store.list_lead_lifecycle_events(lead_id)

    def _evidence_ids(self, lead: dict[str, object]) -> list[str]:
        try:
            values = json.loads(str(lead["evidence_ids_json"]))
        except json.JSONDecodeError:
            return []
        return [str(item) for item in values] if isinstance(values, list) else []

    def _validate_evidence(
        self, engagement_id: str, evidence_ids: list[str]
    ) -> None:
        for evidence_id in evidence_ids:
            record = self.store.get_evidence(evidence_id)
            if record is None:
                raise LeadDenied("Lead Evidence does not exist")
            if record["engagement_id"] != engagement_id:
                raise LeadDenied("Lead Evidence belongs to another Engagement")
            self.evidence_store.read_verified(
                evidence_id,
                accessor="lead-intelligence",
                purpose="lead-lifecycle-provenance",
            )

    def record_finding_for_leads(
        self, engagement_id: str, *, hypothesis_id: str, finding_id: str
    ) -> list[dict[str, object]]:
        updated = []
        for lead in self.store.list_leads(engagement_id):
            if (
                str(lead["lead_lifecycle"]) == "HYPOTHESIS"
                and str(lead.get("hypothesis_id") or "") == hypothesis_id
            ):
                updated.append(
                    self.link_finding(
                        str(lead["lead_id"]),
                        finding_id,
                        rationale="Linked hypothesis produced a qualified finding.",
                    )
                )
        return updated

    def record_report_for_leads(
        self, engagement_id: str, *, finding_id: str, report_id: str
    ) -> list[dict[str, object]]:
        updated = []
        for lead in self.store.list_leads(engagement_id):
            if (
                str(lead["lead_lifecycle"]) == "CONFIRMED_VULNERABILITY"
                and str(lead.get("finding_id") or "") == finding_id
            ):
                updated.append(
                    self.link_report(
                        str(lead["lead_id"]),
                        report_id,
                        rationale="Linked confirmed finding became report-ready.",
                    )
                )
        return updated
