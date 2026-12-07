"""Adaptive investigation reassessment and explainable exploration allocation."""
from __future__ import annotations

from datetime import datetime, timezone

from research_core.entities import HypothesisLifecycle
from research_core.store import Store


class AdaptiveInvestigationService:
    def __init__(self, store: Store, hypothesis_engine: object | None = None):
        self.store = store
        self.hypothesis_engine = hypothesis_engine

    def apply_safe_actions(self, engagement_id: str) -> dict[str, object]:
        """Apply only planning actions; revision/reopen/review remain proposals."""
        if self.hypothesis_engine is None:
            raise ValueError("Safe action application requires a Hypothesis Engine")
        applied: list[str] = []
        skipped: list[dict[str, object]] = []
        for action in self.store.list_adaptive_actions(engagement_id):
            if action["status"] != "PROPOSED":
                continue
            if action["action_type"] != "PLAN_TEST":
                skipped.append(
                    {
                        "action_id": action["action_id"],
                        "action_type": action["action_type"],
                        "reason": "Requires researcher or hypothesis-engine review",
                    }
                )
                continue
            hypothesis_id = action["hypothesis_id"]
            if not hypothesis_id:
                skipped.append(
                    {
                        "action_id": action["action_id"],
                        "action_type": action["action_type"],
                        "reason": "No hypothesis binding",
                    }
                )
                continue
            existing = [
                plan
                for plan in self.store.list_test_plans(engagement_id)
                if plan["hypothesis_id"] == hypothesis_id
            ]
            if existing:
                self.store.set_adaptive_action_status(
                    action["action_id"], status="APPLIED"
                )
                applied.append(str(action["action_id"]))
                continue
            try:
                self.hypothesis_engine.create_test_plan(engagement_id, hypothesis_id)
            except Exception as exc:
                self.store.set_adaptive_action_status(
                    action["action_id"], status="BLOCKED"
                )
                skipped.append(
                    {
                        "action_id": action["action_id"],
                        "action_type": action["action_type"],
                        "reason": type(exc).__name__,
                    }
                )
                continue
            self.store.set_adaptive_action_status(
                action["action_id"], status="APPLIED"
            )
            applied.append(str(action["action_id"]))
        return {
            "engagement_id": engagement_id,
            "applied": applied,
            "applied_count": len(applied),
            "skipped": skipped,
            "policy": "Only PLAN_TEST actions are auto-applied; mutations require review.",
        }

    def allocate(
        self,
        engagement_id: str,
        *,
        limit: int = 5,
    ) -> dict[str, object]:
        if limit <= 0:
            raise ValueError("Allocation limit must be positive")
        hypotheses = self.store.list_hypotheses(engagement_id)
        if not hypotheses:
            return {"engagement_id": engagement_id, "allocation": [], "note": "No hypotheses"}
        quality = {
            str(item["hypothesis_id"]): item
            for item in self.store.list_hypothesis_quality(engagement_id)
        }
        plans = self.store.list_test_plans(engagement_id)
        attempts = self.store.list_test_attempts(engagement_id)
        plan_counts: dict[str, int] = {}
        for plan in plans:
            key = str(plan["hypothesis_id"])
            plan_counts[key] = plan_counts.get(key, 0) + 1
        attempt_counts: dict[str, int] = {}
        for attempt in attempts:
            key = str(attempt["hypothesis_id"])
            attempt_counts[key] = attempt_counts.get(key, 0) + 1
        scored = []
        context_blocked = []
        for hypothesis in hypotheses:
            lifecycle = str(hypothesis["lifecycle"])
            if lifecycle in {
                HypothesisLifecycle.CONCLUDED.value,
                HypothesisLifecycle.NEEDS_CONTEXT.value,
                HypothesisLifecycle.DRAFT.value,
                HypothesisLifecycle.BLOCKED.value,
                HypothesisLifecycle.DEFERRED.value,
            }:
                if lifecycle == HypothesisLifecycle.NEEDS_CONTEXT.value:
                    context_blocked.append(str(hypothesis["hypothesis_id"]))
                continue
            hypothesis_id = str(hypothesis["hypothesis_id"])
            quality_item = quality.get(hypothesis_id, {})
            base = float(quality_item.get("priority_score", 0.3))
            attempts_count = attempt_counts.get(hypothesis_id, 0)
            plans_count = plan_counts.get(hypothesis_id, 0)
            novelty = 1.0 if attempts_count == 0 else max(0.1, 1.0 / (attempts_count + 1))
            coverage_gap = 1.0 if plans_count == 0 else max(0.1, 1.0 / (plans_count + 1))
            starvation = 0.2 if attempts_count == 0 else 0.0
            score = round(
                base * 0.45 + novelty * 0.25 + coverage_gap * 0.20 + starvation * 0.10,
                4,
            )
            scored.append(
                {
                    "hypothesis_id": hypothesis_id,
                    "title": hypothesis["title"],
                    "score": score,
                    "confidence": hypothesis["confidence"],
                    "attempts": attempts_count,
                    "test_plans": plans_count,
                    "novelty": round(novelty, 4),
                    "coverage_gap": round(coverage_gap, 4),
                    "starvation_boost": starvation,
                    "rationale": (
                        f"priority={base:.2f}; novelty={novelty:.2f}; "
                        f"coverage_gap={coverage_gap:.2f}; "
                        f"starvation_boost={starvation:.2f}"
                    ),
                }
            )
        scored.sort(key=lambda item: (-item["score"], item["hypothesis_id"]))
        selected = scored[:limit]
        unexplored = [item for item in scored if item["attempts"] == 0]
        if unexplored and not any(item["attempts"] == 0 for item in selected):
            selected[-1] = max(unexplored, key=lambda item: item["score"])
        selected.sort(key=lambda item: (-item["score"], item["hypothesis_id"]))
        return {
            "engagement_id": engagement_id,
            "allocation": selected,
            "candidate_count": len(scored),
            "context_blocked": context_blocked,
            "starvation_prevented": bool(
                unexplored and any(item["attempts"] == 0 for item in selected)
            ),
            "note": "Explainable local allocation; it proposes work, it does not authorize execution.",
        }

    def reassess(self, engagement_id: str) -> dict[str, object]:
        hypotheses = self.store.list_hypotheses(engagement_id)
        plans = self.store.list_test_plans(engagement_id)
        attempts = self.store.list_test_attempts(engagement_id)
        contradictions = self.store.list_contradictions(engagement_id)
        planned = {str(item["hypothesis_id"]) for item in plans}
        evidence_ids = {
            str(item["evidence_id"]) for item in self.store.list_evidence(engagement_id)
        }
        attempt_by_hypothesis: dict[str, list[dict[str, object]]] = {}
        for attempt in attempts:
            attempt_by_hypothesis.setdefault(str(attempt["hypothesis_id"]), []).append(attempt)
        actions: list[dict[str, object]] = []
        for hypothesis in hypotheses:
            hypothesis_id = str(hypothesis["hypothesis_id"])
            lifecycle = str(hypothesis["lifecycle"])
            if lifecycle in {"CONCLUDED", HypothesisLifecycle.CONCLUDED.value}:
                continue
            if hypothesis_id not in planned and lifecycle in {
                "READY_FOR_TESTING",
                HypothesisLifecycle.READY_FOR_TESTING.value,
            }:
                actions.append(
                    self._action(
                        engagement_id,
                        "PLAN_TEST",
                        hypothesis_id,
                        "Hypothesis is ready but has no Test Plan.",
                    )
                )
            latest = (attempt_by_hypothesis.get(hypothesis_id) or [None])[-1]
            if latest is not None and latest.get("result") in {
                "INCONCLUSIVE",
                "NOT_SUPPORTED",
                "BLOCKED",
            }:
                referenced = set(
                    __import__("json").loads(str(hypothesis["evidence_ids_json"]))
                )
                unreferenced = sorted(evidence_ids - referenced)
                rationale = (
                    f"Latest attempt result is {latest.get('result')}; "
                    "reassess the claim, preconditions, or baseline before retesting."
                )
                if unreferenced:
                    rationale += (
                        f" {len(unreferenced)} unreferenced Evidence record(s) "
                        "are available for evidence-driven reassessment."
                    )
                actions.append(
                    self._action(
                        engagement_id,
                        "REVISE_OR_REOPEN",
                        hypothesis_id,
                        rationale,
                        payload={"evidence_ids": unreferenced},
                    )
                )
        # Feature Review follow-ups are created and consumed through
        # ``record_feature_review_checkpoint`` and
        # ``FeatureReviewer.process_follow_up_actions``. Adaptive reassessment
        # deliberately does not emit a second, unconsumed action vocabulary for
        # the same condition; one action per condition keeps the control plane
        # unambiguous.
        if contradictions:
            actions.append(
                self._action(
                    engagement_id,
                    "REVIEW_CONTRADICTION",
                    contradictions[0]["contradiction_id"],
                    "Unresolved knowledge contradictions require review.",
                    hypothesis_id=None,
                )
            )
        return {
            "engagement_id": engagement_id,
            "actions": actions,
            "allocation": self.allocate(engagement_id)["allocation"],
            "note": (
                "Actions are proposals with reasons; they do not mutate hypotheses, "
                "authorize execution, or close investigations automatically."
            ),
        }

    def expire_proposals(
        self, engagement_id: str, *, older_than_hours: float = 24.0
    ) -> dict[str, object]:
        if older_than_hours < 0:
            raise ValueError("Expiry threshold must not be negative")
        now = datetime.now(timezone.utc)
        expired: list[str] = []
        for action in self.store.list_adaptive_actions(engagement_id):
            if action["status"] != "PROPOSED":
                continue
            created = datetime.fromisoformat(str(action["created_at"]))
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            age_hours = (now - created).total_seconds() / 3600
            if age_hours >= older_than_hours:
                self.store.set_adaptive_action_status(
                    str(action["action_id"]), status="EXPIRED"
                )
                expired.append(str(action["action_id"]))
        return {"engagement_id": engagement_id, "expired": expired, "count": len(expired)}

    def _action(
        self,
        engagement_id: str,
        action_type: str,
        reference_id: str,
        rationale: str,
        *,
        hypothesis_id: str | None = None,
        payload: dict[str, object] | None = None,
    ) -> dict[str, object]:
        existing = self.store.find_any_adaptive_action(
            engagement_id, action_type, reference_id
        )
        if existing is not None:
            return existing
        return self.store.create_adaptive_action(
            engagement_id,
            action_type=action_type,
            reference_id=reference_id,
            hypothesis_id=hypothesis_id or (
                reference_id if action_type in {"PLAN_TEST", "REVISE_OR_REOPEN"} else None
            ),
            rationale=rationale,
            payload=payload,
        )
