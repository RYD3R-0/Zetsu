"""Approved Lead Intelligence lifecycle.

Leads are observations. They are not Evidence and never become vulnerability
conclusions by themselves; every lifecycle transition requires valid ownership
and provenance, and vulnerability conclusions still follow the approved
verification workflow.

Design notes
------------
* Lifecycle state is intentionally separate from an investigation outcome.
  ``NOT_VULNERABLE`` / ``NOT_EXPLOITABLE`` / ``NOT_REPORTABLE`` / ``UNRESOLVED``
  are non-reportable investigation outcomes, not proof that a feature is safe.
* A Lead may be reused by *multiple* Hypotheses. Reuse is recorded in
  ``lead_hypotheses`` so the historical linkage survives a reopened Lead.
* Evidence ownership *and* integrity are re-checked at every decision point
  (verify/confirm), not only at creation. The verified digests are snapshotted
  into the append-only lifecycle event so the decision is reproducible.
* All automated (Orchestrator) transitions pass a deterministic idempotency key
  so replays never create duplicate lifecycle events or reopen closed Leads.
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

    # -- creation -----------------------------------------------------------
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

    # -- decision points ----------------------------------------------------
    def verify(
        self,
        lead_id: str,
        *,
        rationale: str,
        idempotency_key: str = "",
    ) -> dict[str, object]:
        lead = self._require_lead(lead_id)
        snapshot = self._validate_evidence_snapshot(
            str(lead["engagement_id"]), self._evidence_ids(lead)
        )
        return self.store.transition_lead_lifecycle(
            lead_id,
            to_state="VERIFIED_LEAD",
            related_id="",
            rationale=rationale,
            idempotency_key=idempotency_key,
            evidence_snapshot=snapshot,
        )

    def link_hypothesis(
        self,
        lead_id: str,
        hypothesis_id: str,
        *,
        rationale: str,
        linkage: str = "SUPPORTING",
        idempotency_key: str = "",
    ) -> dict[str, object]:
        lead = self._require_lead(lead_id)
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        engagement_id = str(lead["engagement_id"])
        # Record the (possibly additional) hypothesis reuse link first.
        self.store.link_lead_hypothesis(
            lead_id,
            hypothesis_id,
            engagement_id=engagement_id,
            linkage=linkage,
            rationale=rationale,
            idempotency_key=idempotency_key,
            evidence_snapshot=self._validate_evidence_snapshot(
                engagement_id, self._evidence_ids(lead)
            ),
        )
        current = self.store.get_lead(lead_id)
        state = str(current["lead_lifecycle"]) if current else ""
        if state in {"OBSERVATION", "VERIFIED_LEAD", "UNRESOLVED"}:
            return self.store.transition_lead_lifecycle(
                lead_id,
                to_state="HYPOTHESIS",
                related_id=hypothesis_id,
                rationale=rationale,
                idempotency_key=(idempotency_key + ":transition")
                if idempotency_key
                else "",
                evidence_snapshot=self._validate_evidence_snapshot(
                    engagement_id, self._evidence_ids(lead)
                ),
            )
        # Already in (or past) the hypothesis stage: reuse link is enough.
        return current  # type: ignore[return-value]

    def link_finding(
        self,
        lead_id: str,
        finding_id: str,
        *,
        rationale: str,
        idempotency_key: str = "",
    ) -> dict[str, object]:
        lead = self._require_lead(lead_id)
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        if (
            str(lead["lead_lifecycle"]) == "CONFIRMED_VULNERABILITY"
            and str(lead.get("finding_id") or "") == finding_id
        ):
            # Confirmation is now performed by the store when the finding reaches
            # CONFIRMED, so a caller that links a finding afterwards is describing
            # a state that already holds. Idempotent success here, rather than a
            # self-transition error, keeps both call orders valid.
            return lead
        snapshot = self._validate_evidence_snapshot(
            str(lead["engagement_id"]), self._evidence_ids(lead)
        )
        return self.store.transition_lead_lifecycle(
            lead_id,
            to_state="CONFIRMED_VULNERABILITY",
            related_id=finding_id,
            rationale=rationale,
            idempotency_key=idempotency_key or f"confirm:{finding_id}",
            evidence_snapshot=snapshot,
        )

    def link_report(
        self,
        lead_id: str,
        report_id: str,
        *,
        rationale: str,
        idempotency_key: str = "",
    ) -> dict[str, object]:
        lead = self._require_lead(lead_id)
        report = self.store.get_report(report_id)
        if report is None:
            raise KeyError("Report does not exist")
        snapshot = self._validate_evidence_snapshot(
            str(lead["engagement_id"]), self._evidence_ids(lead)
        )
        return self.store.transition_lead_lifecycle(
            lead_id,
            to_state="REPORTABLE_FINDING",
            related_id=report_id,
            rationale=rationale,
            idempotency_key=idempotency_key or f"report:{report_id}",
            evidence_snapshot=snapshot,
        )

    def record_outcome(
        self,
        lead_id: str,
        *,
        to_state: str,
        rationale: str,
        idempotency_key: str = "",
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
            idempotency_key=idempotency_key,
        )

    def reopen(
        self,
        lead_id: str,
        *,
        rationale: str,
        idempotency_key: str = "",
    ) -> dict[str, object]:
        """Reopen a non-reportable Lead for renewed verification."""
        lead = self._require_lead(lead_id)
        snapshot = self._validate_evidence_snapshot(
            str(lead["engagement_id"]), self._evidence_ids(lead)
        )
        return self.store.transition_lead_lifecycle(
            lead_id,
            to_state="VERIFIED_LEAD",
            related_id="",
            rationale=rationale,
            idempotency_key=idempotency_key,
            evidence_snapshot=snapshot,
        )

    # -- reads --------------------------------------------------------------
    def history(self, lead_id: str) -> list[dict[str, object]]:
        return self.store.list_lead_lifecycle_events(lead_id)

    def hypotheses(self, lead_id: str) -> list[dict[str, object]]:
        return self.store.list_lead_hypotheses(lead_id)

    def hypothesis_history(self, lead_id: str) -> list[dict[str, object]]:
        return self.store.list_lead_hypothesis_events(lead_id)

    def snapshot(self, engagement_id: str) -> list[dict[str, object]]:
        items = []
        for lead in self.store.list_leads(engagement_id):
            items.append(
                {
                    "lead_id": lead["lead_id"],
                    "title": lead["title"],
                    "lifecycle": lead["lead_lifecycle"],
                    "hypothesis_id": lead["hypothesis_id"],
                    "finding_id": lead["finding_id"],
                    "report_id": lead["report_id"],
                    "hypotheses": [
                        h["hypothesis_id"]
                        for h in self.store.list_lead_hypotheses(
                            str(lead["lead_id"])
                        )
                    ],
                }
            )
        return items

    # -- orchestration linkage ---------------------------------------------
    def record_finding_for_leads(
        self, engagement_id: str, *, hypothesis_id: str, finding_id: str
    ) -> list[dict[str, object]]:
        """Attach a new finding to the Leads that informed its Hypothesis.

        This deliberately does **not** advance a Lead to
        ``CONFIRMED_VULNERABILITY``. A finding is created as ``CANDIDATE`` and
        only becomes ``CONFIRMED`` once a deterministic verification backs it, so
        promoting the Lead here would claim a confirmed vulnerability on an
        unverified record. The promotion happens in
        ``Store.set_finding_qualification`` when the finding actually reaches
        ``CONFIRMED``, inside the same transaction, so the Lead lifecycle can
        never lead the finding it describes.

        Leads are still recorded as related to the finding at creation time via
        ``leads.finding_id``, which is what the later promotion matches on.
        """
        updated = []
        for lead in self.store.list_leads_by_hypothesis(hypothesis_id):
            if str(lead["engagement_id"]) != engagement_id:
                continue
            if str(lead["lead_lifecycle"]) not in {"HYPOTHESIS", "VERIFIED_LEAD"}:
                continue
            current = self.store.get_lead(str(lead["lead_id"]))
            if current is not None and str(current.get("finding_id") or "") == finding_id:
                continue
            self.store.attach_lead_finding(str(lead["lead_id"]), finding_id)
            refreshed = self.store.get_lead(str(lead["lead_id"]))
            if refreshed is not None:
                updated.append(refreshed)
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
                        rationale=(
                            "Linked confirmed finding became report-ready."
                        ),
                    )
                )
        return updated

    # -- internals ----------------------------------------------------------
    def _require_lead(self, lead_id: str) -> dict[str, object]:
        lead = self.store.get_lead(lead_id)
        if lead is None:
            raise KeyError("Lead does not exist")
        return lead

    def _evidence_ids(self, lead: dict[str, object]) -> list[str]:
        try:
            values = json.loads(str(lead["evidence_ids_json"]))
        except json.JSONDecodeError:
            return []
        return [str(item) for item in values] if isinstance(values, list) else []

    def _validate_evidence(self, engagement_id: str, evidence_ids: list[str]) -> None:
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

    def _validate_evidence_snapshot(
        self, engagement_id: str, evidence_ids: list[str]
    ) -> list[dict[str, object]]:
        """Re-verify Evidence integrity/ownership at decision time and snapshot it."""
        self._validate_evidence(engagement_id, evidence_ids)
        snapshot = []
        for evidence_id in evidence_ids:
            record = self.store.get_evidence(evidence_id)
            if record is None:
                continue
            snapshot.append(
                {
                    "evidence_id": str(record["evidence_id"]),
                    "engagement_id": str(record["engagement_id"]),
                    "sha256": str(record["sha256"]),
                }
            )
        return snapshot
