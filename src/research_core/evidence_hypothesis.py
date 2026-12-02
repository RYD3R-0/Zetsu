"""Evidence-gated hypothesis revision, split, and merge."""
from __future__ import annotations

import json

from research_core.store import EvidenceStore, Store


class EvidenceDrivenHypothesisService:
    def __init__(
        self,
        store: Store,
        hypothesis_engine: object,
        evidence_store: EvidenceStore,
    ):
        self.store = store
        self.hypothesis_engine = hypothesis_engine
        self.evidence_store = evidence_store

    def evaluate(
        self, hypothesis_id: str, *, evidence_ids: list[str]
    ) -> dict[str, object]:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        engagement_id = str(hypothesis["engagement_id"])
        existing = set(json.loads(str(hypothesis["evidence_ids_json"])))
        new_evidence = [item for item in evidence_ids if item not in existing]
        checks = {
            "evidence_supplied": bool(evidence_ids),
            "new_evidence_present": bool(new_evidence),
            "evidence_owned_and_verified": False,
            "no_confirmed_supported_attempt": True,
        }
        for evidence_id in evidence_ids:
            record = self.store.get_evidence(evidence_id)
            if record is None or record["engagement_id"] != engagement_id:
                return {
                    "hypothesis_id": hypothesis_id,
                    "checks": checks,
                    "eligible": False,
                    "reason": "Evidence must belong to the same Engagement",
                }
            try:
                self.evidence_store.read_verified(
                    evidence_id,
                    accessor="evidence-hypothesis",
                    purpose="revision-threshold-evaluation",
                )
            except (KeyError, ValueError, FileNotFoundError):
                return {
                    "hypothesis_id": hypothesis_id,
                    "checks": checks,
                    "eligible": False,
                    "reason": "Evidence integrity verification failed",
                }
        checks["evidence_owned_and_verified"] = True
        attempts = [
            item
            for item in self.store.list_test_attempts(engagement_id)
            if item["hypothesis_id"] == hypothesis_id
        ]
        if attempts and attempts[-1].get("result") == "SUPPORTED":
            checks["no_confirmed_supported_attempt"] = False
        eligible = all(checks.values())
        return {
            "hypothesis_id": hypothesis_id,
            "checks": checks,
            "new_evidence_ids": new_evidence,
            "eligible": eligible,
            "reason": (
                "New, verified Evidence with no confirmed supported attempt."
                if eligible
                else "Safety threshold not met; revision/split/merge remains blocked"
            ),
        }

    def apply_revision(
        self,
        hypothesis_id: str,
        *,
        evidence_ids: list[str],
        claim: str,
        confidence: str,
        rationale: str,
    ) -> dict[str, object]:
        evaluation = self.evaluate(hypothesis_id, evidence_ids=evidence_ids)
        if not evaluation["eligible"]:
            raise ValueError(str(evaluation["reason"]))
        revised = self.hypothesis_engine.revise_hypothesis(
            hypothesis_id,
            claim=claim,
            confidence=confidence,
            rationale=rationale,
            evidence_ids=evidence_ids,
        )
        self._audit(
            str(revised["engagement_id"]),
            "EVIDENCE_REVISION",
            hypothesis_id,
            rationale,
        )
        return {**revised, "evaluation": evaluation}

    def apply_split(
        self,
        hypothesis_id: str,
        *,
        evidence_ids: list[str],
        children: list[dict[str, str]],
        rationale: str,
    ) -> dict[str, object]:
        if len(children) < 2:
            raise ValueError("Evidence-gated split requires at least two children")
        evaluation = self.evaluate(hypothesis_id, evidence_ids=evidence_ids)
        if not evaluation["eligible"]:
            raise ValueError(str(evaluation["reason"]))
        created = self.hypothesis_engine.split_hypothesis(
            hypothesis_id, children=children, rationale=rationale
        )
        self._audit(
            str(self.store.get_hypothesis(hypothesis_id)["engagement_id"]),
            "EVIDENCE_SPLIT",
            hypothesis_id,
            rationale,
        )
        return {"parent_id": hypothesis_id, "children": created, "evaluation": evaluation}

    def apply_merge(
        self,
        hypothesis_ids: list[str],
        *,
        evidence_ids: list[str],
        title: str,
        claim: str,
        confidence: str,
        rationale: str,
    ) -> dict[str, object]:
        if len(hypothesis_ids) < 2:
            raise ValueError("Evidence-gated merge requires at least two hypotheses")
        first = self.store.get_hypothesis(hypothesis_ids[0])
        if first is None:
            raise KeyError("Hypothesis does not exist")
        existing = set()
        for hypothesis_id in hypothesis_ids:
            hypothesis = self.store.get_hypothesis(hypothesis_id)
            if hypothesis is None or hypothesis["engagement_id"] != first["engagement_id"]:
                raise ValueError("Merged hypotheses must share an Engagement")
            existing.update(json.loads(str(hypothesis["evidence_ids_json"])))
        evaluation = self.evaluate(hypothesis_ids[0], evidence_ids=evidence_ids)
        if not evaluation["eligible"]:
            raise ValueError(str(evaluation["reason"]))
        for hypothesis_id in hypothesis_ids:
            attempts = [
                item
                for item in self.store.list_test_attempts(str(first["engagement_id"]))
                if item["hypothesis_id"] == hypothesis_id
            ]
            if attempts and attempts[-1].get("result") == "SUPPORTED":
                raise ValueError("A supported hypothesis cannot be auto-merged")
        merged = self.hypothesis_engine.merge_hypotheses(
            hypothesis_ids,
            title=title,
            claim=claim,
            confidence=confidence,
            rationale=rationale,
        )
        self._audit(
            str(first["engagement_id"]),
            "EVIDENCE_MERGE",
            str(merged["hypothesis_id"]),
            rationale,
        )
        return {
            **merged,
            "evaluation": {
                **evaluation,
                "evidence_ids": evidence_ids,
                "existing": sorted(existing),
            },
        }

    def _audit(
        self, engagement_id: str, action_type: str, reference_id: str, rationale: str
    ) -> None:
        action = self.store.create_adaptive_action(
            engagement_id,
            action_type=action_type,
            reference_id=reference_id,
            hypothesis_id=reference_id,
            rationale=rationale,
        )
        if action["status"] == "PROPOSED":
            self.store.set_adaptive_action_status(
                str(action["action_id"]), status="APPLIED"
            )
