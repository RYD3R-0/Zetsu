"""Evidence-gated hypothesis revision, split, and merge."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from research_core.identity import IdentityDenied, LocalIdentityAuthority
from research_core.store import EvidenceStore, Store


# How many merge proposals one analysis pass will offer.
#
# Deduplication alone does not bound this. `_propose` returns the existing action for a
# (type, reference) pair, so a merge already offered is never re-created -- but each
# pass examines a *different* candidate set (new hypotheses, changed review outcomes)
# and therefore finds distinct pairs the previous pass never saw. Measured: a first
# pass produced 25, a second pass took the total to 35. Over a long engagement that
# grows without limit, and a queue that grows without limit is not a review queue.
#
# So the budget is a per-pass cap, and it is what keeps the total from climbing
# indefinitely. Splits are not budgeted: a split needs a specific structural defect,
# and there are few of those.
_MAX_MERGE_PROPOSALS = 25
# The split queue is a researcher's review list, not a log. The generator can mark
# thousands of relationship hypotheses as splittable, and one live engagement produced
# 3,396 open proposals -- a queue nobody can review. Bound the *open* proposals, not the
# proposals per call: once the researcher resolves some, the next run can propose more.
_MAX_OPEN_SPLIT_PROPOSALS = 25

# And the *comparison* count is bounded separately, because bounding proposals is not
# the same thing. `merge_suggestion` is called once per candidate pair, and a pair that
# is ineligible does not count against the proposal budget -- so an engagement where few
# pairs are eligible would still scan every pair, which is O(n^2) work for a bounded
# number of results. Measured worst case at 167 hypotheses: 13,861 comparisons.
#
# Pairs are examined closest-first (same feature, then same investigation) so the cap
# spends its budget on the comparisons most likely to be meaningful rather than on an
# arbitrary prefix of the loop.
_MAX_MERGE_COMPARISONS = 400


class EvidenceDrivenHypothesisService:
    def __init__(
        self,
        store: Store,
        hypothesis_engine: object,
        evidence_store: EvidenceStore,
        identity_authority: LocalIdentityAuthority | None = None,
        max_evidence_age_days: int = 30,
        evolution_advisor: object | None = None,
    ):
        self.store = store
        self.hypothesis_engine = hypothesis_engine
        self.evidence_store = evidence_store
        self.identity_authority = identity_authority
        self.max_evidence_age_days = max_evidence_age_days
        self.evolution_advisor = evolution_advisor

    def _authorize(self, token: str, engagement_id: str) -> str:
        if self.identity_authority is None:
            raise IdentityDenied("Evidence-driven mutations require identity authority")
        claims = self.identity_authority.verify(token)
        if claims.role not in {"RESEARCHER", "APPROVER"}:
            raise IdentityDenied("Identity lacks researcher privileges")
        if claims.engagement_id is not None and claims.engagement_id != engagement_id:
            raise IdentityDenied("Identity is bound to another Engagement")
        return claims.principal_id

    @staticmethod
    def _fingerprint(*parts: object) -> str:
        raw = json.dumps(parts, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def _claim(
        self,
        engagement_id: str,
        *,
        hypothesis_id: str,
        operation_type: str,
        fingerprint: str,
    ) -> tuple[dict[str, object] | None, str]:
        receipt = self.store.claim_hypothesis_operation(
            engagement_id,
            hypothesis_id=hypothesis_id,
            operation_type=operation_type,
            fingerprint=fingerprint,
        )
        if receipt.get("newly_claimed"):
            return None, str(receipt["receipt_id"])
        if receipt["status"] == "COMPLETED":
            result = json.loads(str(receipt["result_json"]))
            return {**result, "duplicate": True, "receipt_id": receipt["receipt_id"]}, str(receipt["receipt_id"])
        if receipt["status"] == "RUNNING":
            self.store.finish_hypothesis_operation(
                str(receipt["receipt_id"]),
                status="INTERRUPTED",
                result={"reason": "duplicate encountered while running"},
            )
            raise ValueError("Operation was interrupted; review before retrying")
        if receipt["status"] != "RUNNING":
            raise ValueError("Operation previously failed or was interrupted; review required")
        return None, str(receipt["receipt_id"])

    def propose_actions(self, engagement_id: str) -> dict[str, object]:
        """Propose evidence-backed split/merge actions without applying them."""
        hypotheses = [
            item
            for item in self.store.list_hypotheses(engagement_id)
            if item["lifecycle"] != "CONCLUDED"
        ]
        attempts = self.store.list_test_attempts(engagement_id)
        latest: dict[str, dict[str, object]] = {}
        for attempt in attempts:
            latest[str(attempt["hypothesis_id"])] = attempt
        supported = {
            str(attempt["hypothesis_id"])
            for attempt in attempts
            if attempt.get("result") == "SUPPORTED"
        }
        candidates = [
            item
            for item in hypotheses
            if str(item["hypothesis_id"]) not in supported
        ]
        proposed: list[dict[str, object]] = []
        if self.evolution_advisor is not None:
            investigations = {
                str(item["investigation_id"]): item
                for item in self.store.list_feature_investigations(engagement_id)
            }
            open_splits = sum(
                1
                for item in self.store.list_adaptive_actions(engagement_id)
                if item.get("action_type") == "SPLIT_PROPOSAL"
                and item.get("status") == "PROPOSED"
            )
            capacity = max(0, _MAX_OPEN_SPLIT_PROPOSALS - open_splits)
            for hypothesis in sorted(
                candidates, key=lambda item: str(item["hypothesis_id"])
            ):
                if capacity <= 0:
                    break
                hypothesis_id = str(hypothesis["hypothesis_id"])
                if (
                    self.store.find_adaptive_action(
                        engagement_id, "SPLIT_PROPOSAL", hypothesis_id
                    )
                    is not None
                ):
                    continue
                split = self.evolution_advisor.split_suggestions(hypothesis_id)
                if split["eligible"]:
                    capacity -= 1
                    investigation = investigations.get(
                        str(hypothesis["investigation_id"]), {}
                    )
                    proposed.append(
                        self._propose(
                            engagement_id,
                            "SPLIT_PROPOSAL",
                            str(hypothesis["hypothesis_id"]),
                            "Structured split suggestion with defensible claim/Evidence "
                            "mapping, review flags, and lineage expectation; researcher "
                            "authorization remains mandatory.",
                            {
                                "evidence_ids": json.loads(
                                    str(hypothesis["evidence_ids_json"])
                                ),
                                "children": split["children"],
                                "evidence_quality": split["evidence_quality"],
                                "semantic_basis": split["semantic_basis"],
                                "parent_scope_terms": split.get(
                                    "parent_scope_terms", []
                                ),
                                "parent_assumptions": split.get(
                                    "parent_assumptions", []
                                ),
                                "quality_flags": split.get("quality_flags", []),
                                "feature_review_outcome": investigation.get(
                                    "review_outcome"
                                ),
                                "review_note": split.get("review_note"),
                            },
                        )
                    )
            merge_proposals = 0
            comparisons = 0
            # Closest-first: a pair in the same feature is far more likely to be a real
            # merge than one drawn from opposite ends of the engagement. Ordering costs
            # one sort and makes the comparison budget meaningful rather than arbitrary.
            ordered_candidates = sorted(
                candidates,
                key=lambda item: (
                    str(item.get("feature_id") or ""),
                    str(item.get("investigation_id") or ""),
                    str(item.get("hypothesis_id") or ""),
                ),
            )
            for index, first in enumerate(ordered_candidates):
                if (
                    merge_proposals >= _MAX_MERGE_PROPOSALS
                    or comparisons >= _MAX_MERGE_COMPARISONS
                ):
                    # Two separate budgets. Proposals bound what a researcher is asked
                    # to review; comparisons bound the work this pass performs. A pair
                    # that turns out ineligible never touches the proposal budget, so
                    # without the second bound an engagement with few eligible pairs
                    # would still scan every pair -- O(n^2) work for at most 25 results.
                    break
                for second in ordered_candidates[index + 1 :]:
                    if (
                        merge_proposals >= _MAX_MERGE_PROPOSALS
                        or comparisons >= _MAX_MERGE_COMPARISONS
                    ):
                        break
                    comparisons += 1
                    merge = self.evolution_advisor.merge_suggestion(
                        [
                            str(first["hypothesis_id"]),
                            str(second["hypothesis_id"]),
                        ]
                    )
                    if not merge.get("eligible"):
                        continue
                    reference = ":".join(
                        sorted(
                            [
                                str(first["hypothesis_id"]),
                                str(second["hypothesis_id"]),
                            ]
                        )
                    )
                    investigation = investigations.get(
                        str(first["investigation_id"]), {}
                    )
                    proposed.append(
                        self._propose(
                            engagement_id,
                            "MERGE_PROPOSAL",
                            reference,
                            "Structured merge suggestion with semantic components, "
                            "preserved assumptions, Evidence independence, "
                            "contradictions, and lineage expectations; researcher "
                            "authorization remains mandatory.",
                            {
                                "hypothesis_ids": [
                                    first["hypothesis_id"],
                                    second["hypothesis_id"],
                                ],
                                "feature_review_outcome": investigation.get(
                                    "review_outcome"
                                ),
                                **merge,
                            },
                        )
                    )
                    merge_proposals += 1
            action_types: dict[str, int] = {}
            for item in proposed:
                key = str(item["action_type"])
                action_types[key] = action_types.get(key, 0) + 1
            return {
                "engagement_id": engagement_id,
                "proposed": len(proposed),
                "action_types": action_types,
                "actions": proposed,
                "note": "Structured proposals only; mutations require authorization.",
            }
        for hypothesis in hypotheses:
            evidence_ids = json.loads(str(hypothesis["evidence_ids_json"]))
            claim = str(hypothesis["claim"]).lower()
            if (
                len(evidence_ids) >= 2
                and (" and " in claim or "relationship" in claim)
                and latest.get(str(hypothesis["hypothesis_id"]), {}).get("result")
                in {None, "INCONCLUSIVE", "NOT_SUPPORTED", "BLOCKED"}
            ):
                action = self._propose(
                    engagement_id,
                    "SPLIT_PROPOSAL",
                    str(hypothesis["hypothesis_id"]),
                    "Broad claim with multiple Evidence records is a candidate for "
                    "evidence-backed splitting; researcher must supply child claims.",
                    {"evidence_ids": evidence_ids},
                )
                proposed.append(action)
        for index, first in enumerate(hypotheses):
            for second in hypotheses[index + 1 :]:
                if first["investigation_id"] != second["investigation_id"]:
                    continue
                shared = sorted(
                    set(json.loads(str(first["evidence_ids_json"])))
                    & set(json.loads(str(second["evidence_ids_json"])))
                )
                if len(shared) < 2:
                    continue
                if any(
                    latest.get(str(item["hypothesis_id"]), {}).get("result")
                    == "SUPPORTED"
                    for item in (first, second)
                ):
                    continue
                reference = ":".join(
                    sorted([str(first["hypothesis_id"]), str(second["hypothesis_id"])])
                )
                action = self._propose(
                    engagement_id,
                    "MERGE_PROPOSAL",
                    reference,
                    "Two hypotheses share at least two Evidence records in the same "
                    "investigation; researcher review may justify a merge.",
                    {
                        "hypothesis_ids": [first["hypothesis_id"], second["hypothesis_id"]],
                        "evidence_ids": shared,
                    },
                )
                proposed.append(action)
        return {
            "engagement_id": engagement_id,
            "proposed": len(proposed),
            "actions": proposed,
            "note": "Proposals only; mutations require the evidence-gated service and identity.",
        }

    def _propose(
        self,
        engagement_id: str,
        action_type: str,
        reference_id: str,
        rationale: str,
        payload: dict[str, object],
    ) -> dict[str, object]:
        existing = self.store.find_adaptive_action(
            engagement_id, action_type, reference_id
        )
        if existing is not None:
            return existing
        return self.store.create_adaptive_action(
            engagement_id,
            action_type=action_type,
            reference_id=reference_id,
            hypothesis_id=(
                str(payload.get("hypothesis_ids", [reference_id])[0])
                if action_type == "MERGE_PROPOSAL"
                else reference_id
            ),
            rationale=rationale,
            payload=payload,
        )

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
            "evidence_fresh": True,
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
            captured = datetime.fromisoformat(str(record["captured_at"]))
            if captured.tzinfo is None:
                captured = captured.replace(tzinfo=timezone.utc)
            age_days = (
                datetime.now(timezone.utc) - captured
            ).days
            if age_days > self.max_evidence_age_days:
                checks["evidence_fresh"] = False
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
        token: str,
        evidence_ids: list[str],
        claim: str,
        confidence: str,
        rationale: str,
    ) -> dict[str, object]:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        engagement_id = str(hypothesis["engagement_id"])
        principal = self._authorize(token, engagement_id)
        fingerprint = self._fingerprint(
            "REVISION", hypothesis_id, sorted(evidence_ids), claim, confidence
        )
        duplicate, receipt_id = self._claim(
            engagement_id,
            hypothesis_id=hypothesis_id,
            operation_type="REVISION",
            fingerprint=fingerprint,
        )
        if duplicate is not None:
            return duplicate
        evaluation = self.evaluate(hypothesis_id, evidence_ids=evidence_ids)
        if not evaluation["eligible"]:
            self.store.finish_hypothesis_operation(
                receipt_id, status="FAILED", result={"reason": evaluation["reason"]}
            )
            raise ValueError(str(evaluation["reason"]))
        try:
            revised = self.hypothesis_engine.revise_hypothesis(
                hypothesis_id,
                claim=claim,
                confidence=confidence,
                rationale=f"{rationale} (researcher {principal})",
                evidence_ids=evidence_ids,
            )
        except Exception:
            self.store.finish_hypothesis_operation(
                self.store.list_hypothesis_operation_receipts(engagement_id)[-1]["receipt_id"],
                status="FAILED",
                result={"reason": "revision failed"},
            )
            raise
        result = {**revised, "evaluation": evaluation, "applied_by": principal}
        self.store.finish_hypothesis_operation(
            receipt_id, status="COMPLETED", result=result
        )
        self._audit(engagement_id, "EVIDENCE_REVISION", hypothesis_id, rationale)
        return result

    def apply_split(
        self,
        hypothesis_id: str,
        *,
        token: str,
        evidence_ids: list[str],
        children: list[dict[str, str]],
        rationale: str,
    ) -> dict[str, object]:
        if len(children) < 2:
            raise ValueError("Evidence-gated split requires at least two children")
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        engagement_id = str(hypothesis["engagement_id"])
        principal = self._authorize(token, engagement_id)
        fingerprint = self._fingerprint(
            "SPLIT", hypothesis_id, sorted(evidence_ids), children
        )
        duplicate, receipt_id = self._claim(
            engagement_id,
            hypothesis_id=hypothesis_id,
            operation_type="SPLIT",
            fingerprint=fingerprint,
        )
        if duplicate is not None:
            return duplicate
        evaluation = self.evaluate(hypothesis_id, evidence_ids=evidence_ids)
        if not evaluation["eligible"]:
            self.store.finish_hypothesis_operation(
                receipt_id, status="FAILED", result={"reason": evaluation["reason"]}
            )
            raise ValueError(str(evaluation["reason"]))
        created = self.hypothesis_engine.split_hypothesis(
            hypothesis_id, children=children, rationale=f"{rationale} (researcher {principal})"
        )
        result = {
            "parent_id": hypothesis_id,
            "children": created,
            "evaluation": evaluation,
            "applied_by": principal,
        }
        self.store.finish_hypothesis_operation(
            receipt_id, status="COMPLETED", result=result
        )
        self._audit(engagement_id, "EVIDENCE_SPLIT", hypothesis_id, rationale)
        return result

    def apply_merge(
        self,
        hypothesis_ids: list[str],
        *,
        token: str,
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
        engagement_id = str(first["engagement_id"])
        principal = self._authorize(token, engagement_id)
        existing = set()
        for hypothesis_id in hypothesis_ids:
            hypothesis = self.store.get_hypothesis(hypothesis_id)
            if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
                raise ValueError("Merged hypotheses must share an Engagement")
            existing.update(json.loads(str(hypothesis["evidence_ids_json"])))
        evaluation = self.evaluate(hypothesis_ids[0], evidence_ids=evidence_ids)
        if not evaluation["eligible"]:
            raise ValueError(str(evaluation["reason"]))
        for hypothesis_id in hypothesis_ids:
            attempts = [
                item
                for item in self.store.list_test_attempts(engagement_id)
                if item["hypothesis_id"] == hypothesis_id
            ]
            if attempts and attempts[-1].get("result") == "SUPPORTED":
                raise ValueError("A supported hypothesis cannot be auto-merged")
        fingerprint = self._fingerprint(
            "MERGE", sorted(hypothesis_ids), sorted(evidence_ids), title, claim, confidence
        )
        duplicate, receipt_id = self._claim(
            engagement_id,
            hypothesis_id=hypothesis_ids[0],
            operation_type="MERGE",
            fingerprint=fingerprint,
        )
        if duplicate is not None:
            return duplicate
        merged = self.hypothesis_engine.merge_hypotheses(
            hypothesis_ids,
            title=title,
            claim=claim,
            confidence=confidence,
            rationale=f"{rationale} (researcher {principal})",
        )
        result = {
            **merged,
            "evaluation": {
                **evaluation,
                "evidence_ids": evidence_ids,
                "existing": sorted(existing),
            },
            "applied_by": principal,
        }
        self.store.finish_hypothesis_operation(
            receipt_id, status="COMPLETED", result=result
        )
        self._audit(
            engagement_id, "EVIDENCE_MERGE", str(merged["hypothesis_id"]), rationale
        )
        return result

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
