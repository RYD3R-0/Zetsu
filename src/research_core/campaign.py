"""Autonomous research portfolio planning and bounded campaign execution.

The campaign planner scores Features and Hypotheses from the persisted Engagement
state and produces explainable, budgeted decisions. The campaign service applies
safe planning actions, creates Test Plans, and may request the Orchestrator's
authorized read-only probe path. It never grants execution authority, never
self-approves state-changing operations, and never bypasses Policy or Evidence.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from research_core.adaptive import AdaptiveInvestigationService
from research_core.entities import HypothesisLifecycle
from research_core.store import Store

RUNTIME_SUBCLASS_HINTS = {
    "ACCOUNT_MANAGEMENT": ("AZ-01",),
    "ORGANIZATIONS": ("AZ-02", "AZ-04"),
    "BUSINESS_LOGIC": ("BL-01", "BL-03", "BL-05", "BL-06"),
    "FILE_HANDLING": ("SRF-04", "SRF-05"),
    "AUTHENTICATION": ("AUTH-01", "AUTH-03", "AUTH-04", "AUTH-05"),
    "REST_API": ("AZ-01", "AZ-02", "AZ-04"),
    "GRAPHQL": ("AZ-01", "AZ-02", "AZ-05"),
}
TESTED = {"MOCK_TESTED", "INTEGRATION_TESTED"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _dump(value: object) -> str:
    return json.dumps(value, sort_keys=True)


def _load(value: str | None) -> object:
    return json.loads(str(value or "{}"))


class ResearchPortfolioPlanner:
    def __init__(
        self,
        store: Store,
        evidence_store: object,
        *,
        coverage: object | None = None,
        learning_advisor: object | None = None,
        research_workflow: object | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.coverage = coverage
        self.learning_advisor = learning_advisor
        self.research_workflow = research_workflow

    def _feature_endpoints(self, feature: dict) -> list[dict]:
        try:
            payload = json.loads(
                self.evidence_store.read_verified(
                    str(feature["evidence_id"]),
                    accessor="campaign-planner",
                    purpose="portfolio-feature-model",
                )
            )
        except (KeyError, ValueError, FileNotFoundError, json.JSONDecodeError):
            return []
        endpoints = payload.get("endpoints", [])
        return [item for item in endpoints if isinstance(item, dict)]

    def _coverage_gap(self, subclasses: set[str]) -> tuple[float, list[str]]:
        if self.coverage is None or not subclasses:
            return 0.0, []
        gaps = []
        for subclass_id in sorted(subclasses):
            vector = self.coverage.get_vector(subclass_id)
            if vector is None:
                gaps.append(subclass_id)
                continue
            statuses = vector["vector"]
            if (
                statuses.get("orchestrator_integrated") != "INTEGRATION_TESTED"
                or statuses.get("positive_verification_supported") not in TESTED
                or statuses.get("negative_verification_supported") not in TESTED
            ):
                gaps.append(subclass_id)
        return min(20.0, len(gaps) * 4.0), gaps

    def _learning_boost(self, engagement_id: str, text: str) -> tuple[float, list[str]]:
        if self.learning_advisor is None:
            return 0.0, []
        try:
            result = self.learning_advisor.recommend(
                engagement_id, text, limit=3
            )
        except Exception:
            return 0.0, []
        recommendations = result.get("recommendations", [])
        relevant = [
            str(item.get("title", ""))
            for item in recommendations
            if str(item.get("title", "")).strip()
        ]
        return min(8.0, len(relevant) * 2.0), relevant[:3]

    def plan(
        self, engagement_id: str, *, max_actions: int = 8
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        if max_actions <= 0 or max_actions > 50:
            raise ValueError("Campaign action budget must be between 1 and 50")
        features = self.store.list_features(engagement_id)
        investigations = self.store.list_feature_investigations(engagement_id)
        hypotheses = self.store.list_hypotheses(engagement_id)
        plans = self.store.list_test_plans(engagement_id)
        attempts = self.store.list_test_attempts(engagement_id)
        quality = {
            str(item["hypothesis_id"]): item
            for item in self.store.list_hypothesis_quality(engagement_id)
        }
        by_feature: dict[str, list[dict]] = {}
        for hypothesis in hypotheses:
            by_feature.setdefault(str(hypothesis["feature_id"]), []).append(hypothesis)
        investigation_by_feature = {
            str(item["feature_id"]): item for item in investigations
        }
        planned = {str(item["hypothesis_id"]) for item in plans}
        attempts_by_hypothesis: dict[str, list[dict]] = {}
        for attempt in attempts:
            attempts_by_hypothesis.setdefault(
                str(attempt["hypothesis_id"]), []
            ).append(attempt)
        plans_by_hypothesis: dict[str, list[dict]] = {}
        for plan in plans:
            plans_by_hypothesis.setdefault(
                str(plan["hypothesis_id"]), []
            ).append(plan)
        decisions: list[dict[str, object]] = []
        feature_scores: list[dict[str, object]] = []

        for feature in features:
            feature_id = str(feature["feature_id"])
            related_hypotheses = by_feature.get(feature_id, [])
            investigation = investigation_by_feature.get(feature_id)
            subclasses = set()
            for endpoint in self._feature_endpoints(feature):
                subclasses.update(
                    RUNTIME_SUBCLASS_HINTS.get(
                        str(endpoint.get("function_class") or "").upper(), ()
                    )
                )
            for hypothesis in related_hypotheses:
                scope = _load(str(hypothesis.get("claim_scope_json") or "{}"))
                dimensions = (
                    scope.get("dimensions", {})
                    if isinstance(scope.get("dimensions"), dict)
                    else {}
                )
                subclasses.update(
                    str(item)
                    for item in dimensions.get("subclass_ids", [])
                    if str(item)
                )
            coverage_gap, gap_ids = self._coverage_gap(subclasses)
            unresolved = [
                item
                for item in related_hypotheses
                if item.get("conclusion") == "UNRESOLVED"
                and item.get("lifecycle") != HypothesisLifecycle.CONCLUDED.value
            ]
            feature_score = (
                (80.0 if investigation is None else 0.0)
                + (60.0 if investigation is not None and not related_hypotheses else 0.0)
                + min(24.0, len(unresolved) * 6.0)
                + coverage_gap
            )
            feature_scores.append(
                {
                    "feature_id": feature_id,
                    "name": feature["name"],
                    "score": round(feature_score, 4),
                    "coverage_gaps": gap_ids,
                    "unresolved": len(unresolved),
                    "has_investigation": investigation is not None,
                }
            )
            if investigation is None:
                decisions.append(
                    {
                        "action_type": "OPEN_FEATURE_INVESTIGATION",
                        "target_type": "FEATURE",
                        "target_id": feature_id,
                        "score": round(feature_score + 20.0, 4),
                        "rationale": (
                            "In-scope Feature has no persistent Feature Investigation."
                        ),
                        "detail": {"gap_subclasses": gap_ids},
                    }
                )
                continue
            if not related_hypotheses:
                decisions.append(
                    {
                        "action_type": "GENERATE_HYPOTHESES",
                        "target_type": "INVESTIGATION",
                        "target_id": str(investigation["investigation_id"]),
                        "score": round(feature_score + 15.0, 4),
                        "rationale": (
                            "Investigation exists but has no structured hypotheses."
                        ),
                        "detail": {"feature_id": feature_id},
                    }
                )

        for hypothesis in hypotheses:
            hypothesis_id = str(hypothesis["hypothesis_id"])
            if hypothesis.get("lifecycle") == HypothesisLifecycle.CONCLUDED.value:
                continue
            scope = _load(str(hypothesis.get("claim_scope_json") or "{}"))
            dimensions = (
                scope.get("dimensions", {})
                if isinstance(scope.get("dimensions"), dict)
                else {}
            )
            subclasses = {
                str(item) for item in dimensions.get("subclass_ids", []) if str(item)
            }
            coverage_gap, gap_ids = self._coverage_gap(subclasses)
            boost, learning_titles = self._learning_boost(
                engagement_id,
                f"{hypothesis.get('title', '')} {hypothesis.get('claim', '')}",
            )
            quality_item = quality.get(hypothesis_id, {})
            base = float(quality_item.get("priority_score", 0.3)) * 100.0
            score = (
                base
                + (25.0 if hypothesis_id not in planned else 0.0)
                + (15.0 if not attempts_by_hypothesis.get(hypothesis_id) else 0.0)
                + coverage_gap
                + boost
            )
            latest = (attempts_by_hypothesis.get(hypothesis_id) or [None])[-1]
            if latest is not None and latest.get("result") in {
                "INCONCLUSIVE",
                "NOT_SUPPORTED",
                "BLOCKED_BY_POLICY",
                "INVALID_TEST",
            }:
                score += 12.0
                decisions.append(
                    {
                        "action_type": "REVIEW_HYPOTHESIS",
                        "target_type": "HYPOTHESIS",
                        "target_id": hypothesis_id,
                        "score": round(score, 4),
                        "rationale": (
                            f"Latest attempt result is {latest.get('result')}; "
                            "reassess claim scope, preconditions, or baseline."
                        ),
                        "detail": {
                            "attempt_id": latest.get("test_attempt_id"),
                            "coverage_gaps": gap_ids,
                        },
                    }
                )
            if hypothesis_id not in planned and scope:
                decisions.append(
                    {
                        "action_type": "CREATE_TEST_PLAN",
                        "target_type": "HYPOTHESIS",
                        "target_id": hypothesis_id,
                        "score": round(score + 10.0, 4),
                        "rationale": (
                            "Precise hypothesis is ready and has no Test Plan."
                        ),
                        "detail": {
                            "coverage_gaps": gap_ids,
                            "learning_titles": learning_titles,
                            "operation": dimensions.get("operation", "READ_ONLY"),
                        },
                    }
                )
            for plan in plans_by_hypothesis.get(hypothesis_id, []):
                if attempts_by_hypothesis.get(hypothesis_id):
                    continue
                operation = str(dimensions.get("operation", "READ_ONLY"))
                decisions.append(
                    {
                        "action_type": (
                            "EXECUTE_READ_ONLY_PLAN"
                            if operation == "READ_ONLY"
                            else "PLAN_REQUIRES_APPROVAL"
                        ),
                        "target_type": "HYPOTHESIS",
                        "target_id": hypothesis_id,
                        "score": round(score + 8.0, 4),
                        "rationale": (
                            "Test Plan has no attempt; read-only plans may use the "
                            "Orchestrator's authorized mock probe path."
                            if operation == "READ_ONLY"
                            else "State-changing Test Plan requires explicit approval."
                        ),
                        "detail": {
                            "test_plan_id": plan["test_plan_id"],
                            "operation": operation,
                            "coverage_gaps": gap_ids,
                        },
                    }
                )

        synthesis_reports = self.store.list_synthesis_reports(engagement_id)
        if synthesis_reports:
            try:
                report = _load(str(synthesis_reports[-1].get("report_json") or "{}"))
            except Exception:
                report = {}
            if isinstance(report, dict):
                for chain in report.get("potential_chains", [])[:3]:
                    if not isinstance(chain, dict):
                        continue
                    decisions.append(
                        {
                            "action_type": "REVIEW_CHAIN",
                            "target_type": "HYPOTHESIS_CHAIN",
                            "target_id": (
                                f"{chain.get('source', '')}->{chain.get('target', '')}"
                            ),
                            "score": 45.0,
                            "rationale": (
                                "Advisory synthesis identified a potential chain; "
                                "components retain independent Evidence and conclusions."
                            ),
                            "detail": {
                                "relationship": chain.get("relationship"),
                                "rationale": chain.get("rationale"),
                            },
                        }
                    )
                for contradiction in report.get("contradictions", [])[:3]:
                    if not isinstance(contradiction, dict):
                        continue
                    decisions.append(
                        {
                            "action_type": "REVIEW_CONTRADICTION",
                            "target_type": "FEATURE",
                            "target_id": str(contradiction.get("feature_id", "")),
                            "score": 50.0,
                            "rationale": (
                                "Retained contradictory conclusions require researcher "
                                "or targeted follow-up review; no majority resolution."
                            ),
                            "detail": {
                                "hypothesis_ids": contradiction.get(
                                    "hypothesis_ids", []
                                ),
                                "conclusions": contradiction.get("conclusions", []),
                            },
                        }
                    )

        if self.research_workflow is not None:
            try:
                needs = self.research_workflow.detect_concrete_needs(engagement_id)
            except Exception:
                needs = []
            if needs:
                decisions.append(
                    {
                        "action_type": "RESEARCH_REVIEW",
                        "target_type": "ENGAGEMENT",
                        "target_id": engagement_id,
                        "score": 70.0,
                        "rationale": (
                            "Concrete ResearchNeeds require advisory methodology review."
                        ),
                        "detail": {
                            "needs": [
                                {
                                    "need_id": item.get("need_id"),
                                    "trigger": item.get("trigger"),
                                }
                                for item in needs[:5]
                                if not item.get("duplicate")
                            ]
                        },
                    }
                )

        decisions.sort(key=lambda item: (-float(item["score"]), item["action_type"], item["target_id"]))
        selected = decisions[:max_actions]
        if not selected:
            selected = [
                {
                    "action_type": "STOP",
                    "target_type": "ENGAGEMENT",
                    "target_id": engagement_id,
                    "score": 0.0,
                    "rationale": "No justified autonomous portfolio action remains.",
                    "detail": {},
                }
            ]
        feature_scores.sort(key=lambda item: (-float(item["score"]), item["feature_id"]))
        return {
            "engagement_id": engagement_id,
            "decisions": selected,
            "feature_scores": feature_scores,
            "candidate_decisions": len(decisions),
            "budget": {"max_actions": max_actions},
            "advisory": True,
            "note": "Decisions propose work; execution remains Orchestrator/policy controlled.",
        }


class ResearchCampaignService:
    def __init__(
        self,
        store: Store,
        hypothesis_engine: object,
        hunting_engine: object,
        evidence_store: object,
        *,
        planner: ResearchPortfolioPlanner | None = None,
        coverage: object | None = None,
        learning_advisor: object | None = None,
        research_workflow: object | None = None,
        report_writer: object | None = None,
    ):
        self.store = store
        self.hypothesis_engine = hypothesis_engine
        self.hunting_engine = hunting_engine
        self.evidence_store = evidence_store
        self.planner = planner or ResearchPortfolioPlanner(
            store,
            evidence_store,
            coverage=coverage,
            learning_advisor=learning_advisor,
            research_workflow=research_workflow,
        )
        self.report_writer = report_writer

    def list_campaigns(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM research_campaigns WHERE engagement_id = ? "
                "ORDER BY round_number, created_at",
                (engagement_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["budget"] = _load(str(item.pop("budget_json")))
            item["summary"] = _load(str(item.pop("summary_json")))
            result.append(item)
        return result

    def decisions(self, campaign_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM campaign_decisions WHERE campaign_id = ? "
                "ORDER BY created_at, decision_id",
                (campaign_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["detail"] = _load(str(item.pop("detail_json")))
            result.append(item)
        return result

    def _set_decision(
        self, decision_id: str, *, status: str, detail: dict | None = None
    ) -> None:
        with self.store._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT detail_json FROM campaign_decisions WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            existing = _load(str(row["detail_json"])) if row is not None else {}
            merged = {**(existing if isinstance(existing, dict) else {}), **(detail or {})}
            connection.execute(
                "UPDATE campaign_decisions SET status = ?, detail_json = ? "
                "WHERE decision_id = ?",
                (status, _dump(merged), decision_id),
            )

    def run_round(
        self,
        engagement_id: str,
        *,
        execute_read_only_plan=None,
        max_actions: int = 5,
        round_number: int = 1,
    ) -> dict[str, object]:
        existing = [
            item
            for item in self.list_campaigns(engagement_id)
            if int(item["round_number"]) == round_number
        ]
        if existing:
            campaign = existing[0]
            return {
                "campaign_id": campaign["campaign_id"],
                "status": campaign["status"],
                "duplicate": True,
                "executed": 0,
                "decisions": self.decisions(str(campaign["campaign_id"])),
            }
        plan = self.planner.plan(engagement_id, max_actions=max_actions)
        campaign_id = str(uuid.uuid4())
        now = _now()
        decisions = []
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO research_campaigns
                    (campaign_id, engagement_id, round_number, status,
                     budget_json, summary_json, created_at, completed_at)
                VALUES (?, ?, ?, 'RUNNING', ?, '{}', ?, NULL)
                """,
                (
                    campaign_id,
                    engagement_id,
                    round_number,
                    _dump(plan["budget"]),
                    now,
                ),
            )
            for decision in plan["decisions"]:
                decision_id = str(uuid.uuid4())
                decisions.append({**decision, "decision_id": decision_id})
                connection.execute(
                    """
                    INSERT INTO campaign_decisions
                        (decision_id, campaign_id, engagement_id, action_type,
                         target_type, target_id, score, rationale, status,
                         detail_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PROPOSED', ?, ?)
                    """,
                    (
                        decision_id,
                        campaign_id,
                        engagement_id,
                        decision["action_type"],
                        decision["target_type"],
                        decision["target_id"],
                        float(decision["score"]),
                        decision["rationale"],
                        _dump(decision.get("detail", {})),
                        now,
                    ),
                )
        self.store.publish_event(
            engagement_id,
            event_type="RESEARCH_CAMPAIGN_PLANNED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "campaign_id": campaign_id,
                "decisions": len(decisions),
                "budget": plan["budget"],
                "advisory": True,
            },
        )
        applied = 0
        blocked = 0
        executed = 0
        for decision in decisions:
            action = decision["action_type"]
            target_id = str(decision["target_id"])
            try:
                if action == "OPEN_FEATURE_INVESTIGATION":
                    feature = self.store.get_feature(target_id)
                    if feature is None:
                        raise KeyError("Feature does not exist")
                    payload = json.loads(
                        self.evidence_store.read_verified(
                            str(feature["evidence_id"]),
                            accessor="campaign-service",
                            purpose="open-feature-investigation",
                        )
                    )
                    self.hunting_engine.start_feature_investigation(
                        engagement_id,
                        feature_id=target_id,
                        feature_model={
                            "roles": ["account-a", "account-b"],
                            "trust_boundaries": ["authenticated account", "tenant"],
                            "assumptions": payload.get("security_assumptions", []),
                            "endpoints": payload.get("endpoints", []),
                        },
                    )
                    self._set_decision(decision["decision_id"], status="APPLIED")
                    applied += 1
                elif action == "GENERATE_HYPOTHESES":
                    self.hypothesis_engine.generate_for_investigation(
                        engagement_id, target_id
                    )
                    self._set_decision(decision["decision_id"], status="APPLIED")
                    applied += 1
                elif action == "CREATE_TEST_PLAN":
                    self.hypothesis_engine.create_test_plan(engagement_id, target_id)
                    operation = str(
                        decision.get("detail", {}).get("operation", "READ_ONLY")
                    )
                    if operation == "READ_ONLY" and execute_read_only_plan is not None:
                        result = execute_read_only_plan(engagement_id, target_id)
                        status = str(result.get("status", "APPLIED"))
                        if status in {"SUPPORTED", "NOT_SUPPORTED", "INCONCLUSIVE"}:
                            executed += 1
                            self._set_decision(
                                decision["decision_id"],
                                status="APPLIED",
                                detail={"result": result, "executed": True},
                            )
                        else:
                            blocked += 1
                            self._set_decision(
                                decision["decision_id"],
                                status="BLOCKED",
                                detail={"result": result},
                            )
                    else:
                        self._set_decision(
                            decision["decision_id"], status="ADVISORY"
                        )
                    applied += 1
                elif action == "EXECUTE_READ_ONLY_PLAN":
                    if execute_read_only_plan is None:
                        self._set_decision(
                            decision["decision_id"],
                            status="ADVISORY",
                            detail={
                                "reason": "No authorized read-only probe executor supplied."
                            },
                        )
                    else:
                        result = execute_read_only_plan(engagement_id, target_id)
                        status = str(result.get("status", "APPLIED"))
                        if status in {"SUPPORTED", "NOT_SUPPORTED", "INCONCLUSIVE"}:
                            executed += 1
                            self._set_decision(
                                decision["decision_id"],
                                status="APPLIED",
                                detail={"result": result},
                            )
                        else:
                            blocked += 1
                            self._set_decision(
                                decision["decision_id"],
                                status="BLOCKED",
                                detail={"result": result},
                            )
                elif action in {
                    "PLAN_REQUIRES_APPROVAL",
                    "REVIEW_HYPOTHESIS",
                    "RESEARCH_REVIEW",
                    "REVIEW_CHAIN",
                    "REVIEW_CONTRADICTION",
                }:
                    if action == "REVIEW_HYPOTHESIS":
                        self.store.create_adaptive_action(
                            engagement_id,
                            action_type="REVISE_OR_REOPEN",
                            reference_id=target_id,
                            hypothesis_id=target_id,
                            rationale=decision["rationale"],
                            payload=decision.get("detail", {}),
                        )
                    self._set_decision(decision["decision_id"], status="ADVISORY")
                else:
                    self._set_decision(decision["decision_id"], status="ADVISORY")
            except Exception as exc:
                blocked += 1
                self._set_decision(
                    decision["decision_id"],
                    status="BLOCKED",
                    detail={"error": type(exc).__name__, "message": str(exc)},
                )
        summary = {
            "planned": len(decisions),
            "applied": applied,
            "executed": executed,
            "blocked": blocked,
            "advisory": sum(
                1
                for item in self.decisions(campaign_id)
                if item["status"] == "ADVISORY"
            ),
            "feature_scores": plan["feature_scores"],
        }
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE research_campaigns SET status = 'COMPLETED', "
                "summary_json = ?, completed_at = ? WHERE campaign_id = ?",
                (_dump(summary), _now(), campaign_id),
            )
        self.store.publish_event(
            engagement_id,
            event_type="RESEARCH_CAMPAIGN_COMPLETED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={"campaign_id": campaign_id, **summary},
        )
        return {
            "campaign_id": campaign_id,
            "status": "COMPLETED",
            "duplicate": False,
            "summary": summary,
            "decisions": self.decisions(campaign_id),
        }
