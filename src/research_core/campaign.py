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
from research_core.claim_integrity import validate_claim_scope
from research_core.entities import HypothesisLifecycle
from research_core.graphql_protocol import authoritative_claim_operation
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
        handoff: object | None = None,
        class_readiness: object | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.coverage = coverage
        self.learning_advisor = learning_advisor
        self.research_workflow = research_workflow
        self.handoff = handoff
        self.class_readiness = class_readiness

    def _handoff_context(self, engagement_id: str) -> dict[str, object]:
        """Load the latest persisted Recon Handoff and assess freshness.

        Planning consumes the persisted contract; it never rebuilds Recon data
        independently. A handoff is ACTIVE only when it belongs to this
        Engagement, uses the supported schema, and matches the latest recon run.
        """
        context: dict[str, object] = {
            "status": "UNAVAILABLE",
            "handoff_id": None,
            "created_at": None,
            "recon_run_id": None,
            "payload": {},
            "reason": "No Recon Handoff service is configured.",
        }
        if self.handoff is None:
            return context
        record = self.handoff.latest(engagement_id)
        if record is None:
            return {
                **context,
                "status": "MISSING",
                "reason": "No persisted Recon Handoff exists for this Engagement.",
            }
        payload = record.get("handoff")
        if not isinstance(payload, dict):
            return {
                **context,
                "status": "INVALID",
                "handoff_id": record.get("handoff_id"),
                "reason": "Persisted handoff payload is not a structured object.",
            }
        context.update(
            {
                "handoff_id": record.get("handoff_id"),
                "created_at": record.get("created_at"),
                "recon_run_id": payload.get("recon_run_id"),
                "payload": payload,
                "status": "ACTIVE",
                "reason": "",
            }
        )
        if payload.get("schema_version") != 1:
            context["status"] = "INVALID"
            context["reason"] = "Unsupported Recon Handoff schema version."
            return context
        if payload.get("engagement_id") != engagement_id:
            context["status"] = "INVALID"
            context["reason"] = "Recon Handoff belongs to another Engagement."
            return context
        runs = self.store.list_recon_runs(engagement_id)
        latest_run = str(runs[-1]["recon_run_id"]) if runs else None
        if latest_run is not None and payload.get("recon_run_id") != latest_run:
            context["status"] = "STALE"
            context["reason"] = (
                "Recon results changed after this handoff was produced."
            )
        return context

    @staticmethod
    def _handoff_detail(context: dict[str, object]) -> dict[str, object]:
        return {
            "handoff_id": context.get("handoff_id"),
            "handoff_status": context.get("status"),
            "handoff_created_at": context.get("created_at"),
            "handoff_recon_run_id": context.get("recon_run_id"),
        }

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
        handoff_context = self._handoff_context(engagement_id)
        handoff_payload = (
            handoff_context["payload"]
            if isinstance(handoff_context.get("payload"), dict)
            else {}
        )
        handoff_active = handoff_context["status"] == "ACTIVE"
        handoff_gaps = {
            str(item) for item in handoff_payload.get("coverage_gaps", [])
        } if handoff_active else set()
        handoff_unknowns = (
            list(handoff_payload.get("unknowns", [])) if handoff_active else []
        )
        features = self.store.list_features(engagement_id)
        if handoff_active:
            handoff_feature_ids = {
                str(item.get("feature_id"))
                for item in handoff_payload.get("features", [])
                if isinstance(item, dict) and item.get("feature_id")
            }
            missing_features = handoff_feature_ids - {
                str(item["feature_id"]) for item in features
            }
            for feature_id in sorted(missing_features):
                handoff_unknowns.append(
                    {
                        "kind": "HANDOFF_FEATURE_NOT_FOUND",
                        "feature_id": feature_id,
                    }
                )
            features = [
                item for item in features
                if str(item["feature_id"]) in handoff_feature_ids
            ]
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
            handoff_boost = (
                min(10.0, len(subclasses & handoff_gaps) * 3.0)
                if handoff_gaps
                else 0.0
            )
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
                + handoff_boost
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
            handoff_boost = (
                min(10.0, len(subclasses & handoff_gaps) * 3.0)
                if handoff_gaps
                else 0.0
            )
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
                + handoff_boost
                + boost
            )
            latest = (attempts_by_hypothesis.get(hypothesis_id) or [None])[-1]
            if hypothesis.get("lifecycle") == HypothesisLifecycle.NEEDS_CONTEXT.value:
                decisions.append(
                    {
                        "action_type": "RESOLVE_CONTEXT",
                        "target_type": "HYPOTHESIS",
                        "target_id": hypothesis_id,
                        "score": round(score + 8.0, 4),
                        "rationale": (
                            "Hypothesis is preserved as NEEDS_CONTEXT; its missing "
                            "identities, method, or context must be established before "
                            "a Test Plan can be created."
                        ),
                        "detail": {
                            "reason": "needs_context",
                            "unresolved_cases": scope.get("unresolved_cases", []),
                            "coverage_gaps": gap_ids,
                        },
                    }
                )
                continue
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
            scope_ready = True
            if scope:
                validation = validate_claim_scope(scope)
                if not validation["precise"]:
                    scope_ready = False
                if self.class_readiness is not None:
                    try:
                        self.class_readiness.require_scope(scope)
                    except Exception:
                        scope_ready = False
            if not scope_ready:
                decisions.append(
                    {
                        "action_type": "REVIEW_HYPOTHESIS",
                        "target_type": "HYPOTHESIS",
                        "target_id": hypothesis_id,
                        "score": round(score + 5.0, 4),
                        "rationale": (
                            "Hypothesis does not bind a precise, runtime-supported "
                            "class scope; no Test Plan may execute until resolved."
                        ),
                        "detail": {
                            "reason": "unsupported_or_imprecise_claim_scope",
                            "coverage_gaps": gap_ids,
                        },
                    }
                )
                continue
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
                            "operation": (
                                authoritative_claim_operation(scope)
                                or "STATE_CHANGING"
                            ),
                        },
                    }
                )
            for plan in plans_by_hypothesis.get(hypothesis_id, []):
                if attempts_by_hypothesis.get(hypothesis_id):
                    continue
                operation = (
                    authoritative_claim_operation(scope) or "STATE_CHANGING"
                )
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

        handoff_detail = self._handoff_detail(handoff_context)
        if handoff_context["status"] != "ACTIVE":
            decisions.append(
                {
                    "action_type": "REFRESH_HANDOFF",
                    "target_type": "ENGAGEMENT",
                    "target_id": engagement_id,
                    "score": 95.0 if handoff_context["status"] == "STALE" else 30.0,
                    "rationale": (
                        "Recon Handoff is stale or missing; planning inputs must be "
                        "refreshed before handoff-derived recommendations are trusted."
                    ),
                    "detail": {
                        "handoff_status": handoff_context["status"],
                        "reason": handoff_context["reason"],
                    },
                }
            )
        handoff_recommended_features = {
            str(item.get("feature_id"))
            for item in (
                handoff_payload.get("recommendations", [])
                if handoff_active
                else []
            )
            if isinstance(item, dict)
            and item.get("action") == "OPEN_FEATURE_INVESTIGATION"
            and item.get("feature_id")
        }
        for decision in decisions:
            if (
                decision["action_type"] == "OPEN_FEATURE_INVESTIGATION"
                and str(decision["target_id"]) in handoff_recommended_features
            ):
                decision.setdefault("detail", {})["handoff_recommended"] = True
        if handoff_active:
            for lead in handoff_payload.get("leads", [])[:20]:
                if not isinstance(lead, dict):
                    continue
                evidence_ids = lead.get("evidence_ids")
                if not isinstance(evidence_ids, list):
                    evidence_ids = []
                valid: list[str] = []
                invalid: list[str] = []
                for evidence_id in evidence_ids:
                    record = self.store.get_evidence(str(evidence_id))
                    if (
                        record is not None
                        and record.get("engagement_id") == engagement_id
                    ):
                        valid.append(str(evidence_id))
                    else:
                        invalid.append(str(evidence_id))
                if invalid:
                    handoff_unknowns.append(
                        {
                            "kind": "HANDOFF_LEAD_EVIDENCE_INVALID",
                            "lead_id": lead.get("lead_id"),
                            "evidence_ids": invalid,
                        }
                    )
                if not valid:
                    continue
                decisions.append(
                    {
                        "action_type": "REVIEW_LEAD",
                        "target_type": "LEAD",
                        "target_id": str(lead.get("lead_id")),
                        "score": 55.0,
                        "rationale": (
                            "Recon Handoff Lead has Engagement-owned Evidence and "
                            "requires advisory human or hypothesis review."
                        ),
                        "detail": {
                            "category": lead.get("category"),
                            "confidence": lead.get("confidence"),
                            "evidence_ids": valid,
                            "invalid_evidence_ids": invalid,
                            "handoff_id": handoff_context.get("handoff_id"),
                        },
                    }
                )
        for decision in decisions:
            decision["detail"] = {
                **(decision.get("detail") or {}),
                **handoff_detail,
            }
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
            "handoff": {
                "handoff_id": handoff_context.get("handoff_id"),
                "status": handoff_context.get("status"),
                "created_at": handoff_context.get("created_at"),
                "reason": handoff_context.get("reason"),
                "coverage_gaps": sorted(handoff_gaps),
                "unknowns": handoff_unknowns[:50],
                "auth_contexts": list(handoff_payload.get("auth_contexts", []))
                if handoff_active
                else [],
                "endpoint_templates": len(
                    handoff_payload.get("endpoint_templates", [])
                    if handoff_active
                    else []
                ),
                "leads": len(
                    handoff_payload.get("leads", []) if handoff_active else []
                ),
                "provenance": handoff_payload.get("provenance")
                if handoff_active
                else None,
            },
            "handoff_inconsistencies": handoff_unknowns[:50],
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
        handoff: object | None = None,
        class_readiness: object | None = None,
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
            handoff=handoff,
            class_readiness=class_readiness,
        )
        self.report_writer = report_writer

    def _authoritative_plan_operation(
        self, engagement_id: str, hypothesis_id: str
    ) -> str | None:
        """Resolve operation semantics from the persisted claim, not plan labels."""
        hypothesis = self.store.get_hypothesis(str(hypothesis_id))
        if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
            return None
        try:
            scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        except json.JSONDecodeError:
            return None
        return authoritative_claim_operation(scope)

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
            item["state"] = _load(str(item.pop("state_json", "{}") or "{}"))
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
        campaigns = self.list_campaigns(engagement_id)
        if round_number is None:
            round_number = max(
                [int(item["round_number"]) for item in campaigns], default=0
            ) + 1
        existing = [
            item
            for item in campaigns
            if int(item["round_number"]) == round_number
        ]
        resumed = False
        if existing:
            campaign = existing[0]
            campaign_id = str(campaign["campaign_id"])
            if campaign["status"] == "COMPLETED":
                return {
                    "campaign_id": campaign_id,
                    "status": campaign["status"],
                    "duplicate": True,
                    "executed": 0,
                    "summary": campaign.get("summary", {}),
                    "decisions": self.decisions(campaign_id),
                }
            if campaign["status"] not in {"RUNNING", "INTERRUPTED"}:
                return {
                    "campaign_id": campaign_id,
                    "status": campaign["status"],
                    "duplicate": True,
                    "executed": 0,
                    "summary": campaign.get("summary", {}),
                    "decisions": self.decisions(campaign_id),
                }
            resumed = True
            decisions = self.decisions(campaign_id)
            state = campaign.get("state") or {}
            plan = state.get("plan") if isinstance(state, dict) else None
            if not isinstance(plan, dict):
                plan = {
                    "budget": campaign.get("budget", {"max_actions": max_actions}),
                    "feature_scores": [],
                    "handoff": state.get("handoff", {}) if isinstance(state, dict) else {},
                    "handoff_inconsistencies": [],
                }
            with self.store._connect(immediate=True) as connection:
                connection.execute(
                    "UPDATE research_campaigns SET status = 'RUNNING', "
                    "stop_reason = NULL, updated_at = ? WHERE campaign_id = ?",
                    (_now(), campaign_id),
                )
            self.store.publish_event(
                engagement_id,
                event_type="RESEARCH_CAMPAIGN_RESUMED",
                aggregate_type="engagement",
                aggregate_id=engagement_id,
                payload={
                    "campaign_id": campaign_id,
                    "round_number": round_number,
                    "proposed": sum(
                        1 for item in decisions if item["status"] == "PROPOSED"
                    ),
                },
            )
        else:
            plan = self.planner.plan(engagement_id, max_actions=max_actions)
            campaign_id = str(uuid.uuid4())
            now = _now()
            decisions = []
            state = {
                "plan": plan,
                "handoff": plan.get("handoff", {}),
                "handoff_inconsistencies": plan.get(
                    "handoff_inconsistencies", []
                ),
            }
            with self.store._connect(immediate=True) as connection:
                connection.execute(
                    """
                    INSERT INTO research_campaigns
                        (campaign_id, engagement_id, round_number, status,
                         budget_json, summary_json, created_at, completed_at,
                         handoff_id, state_json, stop_reason, updated_at)
                    VALUES (?, ?, ?, 'RUNNING', ?, '{}', ?, NULL, ?, ?, NULL, ?)
                    """,
                    (
                        campaign_id,
                        engagement_id,
                        round_number,
                        _dump(plan["budget"]),
                        now,
                        (plan.get("handoff") or {}).get("handoff_id"),
                        _dump(state),
                        now,
                    ),
                )
                for decision in plan["decisions"]:
                    decision_id = str(uuid.uuid4())
                    decisions.append(
                        {**decision, "decision_id": decision_id, "status": "PROPOSED"}
                    )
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
                    "handoff_id": (plan.get("handoff") or {}).get("handoff_id"),
                    "handoff_status": (plan.get("handoff") or {}).get("status"),
                },
            )
        applied = 0
        blocked = 0
        executed = 0
        advisory = 0
        processed = 0
        for decision in decisions:
            if decision["status"] != "PROPOSED":
                continue
            processed += 1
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
                        guard = self._authoritative_plan_operation(
                            engagement_id, target_id
                        )
                        if guard != "READ_ONLY":
                            blocked += 1
                            self._set_decision(
                                decision["decision_id"],
                                status="BLOCKED",
                                detail={
                                    "reason": "claim_operation_semantics_mismatch",
                                    "authoritative_operation": guard,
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
                        advisory += 1
                    applied += 1
                elif action == "EXECUTE_READ_ONLY_PLAN":
                    guard = self._authoritative_plan_operation(engagement_id, target_id)
                    if guard != "READ_ONLY":
                        blocked += 1
                        self._set_decision(
                            decision["decision_id"],
                            status="BLOCKED",
                            detail={
                                "reason": "claim_operation_semantics_mismatch",
                                "authoritative_operation": guard,
                            },
                        )
                    elif execute_read_only_plan is None:
                        self._set_decision(
                            decision["decision_id"],
                            status="ADVISORY",
                            detail={
                                "reason": "No authorized read-only probe executor supplied."
                            },
                        )
                        advisory += 1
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
                    "RESOLVE_CONTEXT",
                    "RESEARCH_REVIEW",
                    "REVIEW_CHAIN",
                    "REVIEW_CONTRADICTION",
                    "REVIEW_LEAD",
                    "REFRESH_HANDOFF",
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
                    elif action == "RESOLVE_CONTEXT":
                        self.store.create_adaptive_action(
                            engagement_id,
                            action_type="RESOLVE_CONTEXT",
                            reference_id=target_id,
                            hypothesis_id=target_id,
                            rationale=decision["rationale"],
                            payload=decision.get("detail", {}),
                        )
                    self._set_decision(decision["decision_id"], status="ADVISORY")
                    advisory += 1
                else:
                    self._set_decision(decision["decision_id"], status="ADVISORY")
                    advisory += 1
            except Exception as exc:
                blocked += 1
                self._set_decision(
                    decision["decision_id"],
                    status="BLOCKED",
                    detail={"error": type(exc).__name__, "message": str(exc)},
                )
        final_decisions = self.decisions(campaign_id)
        if any(
            item["action_type"] == "PLAN_REQUIRES_APPROVAL"
            and item["status"] == "ADVISORY"
            for item in final_decisions
        ):
            stop_reason = "APPROVAL_REQUIRED"
        elif blocked > 0 and executed == 0 and applied == 0:
            stop_reason = "BLOCKED"
        elif executed == 0 and applied == 0 and advisory > 0:
            stop_reason = "NO_EXECUTABLE_WORK"
        else:
            stop_reason = "ROUND_COMPLETE"
        summary = {
            "planned": len(decisions),
            "processed": processed,
            "applied": applied,
            "executed": executed,
            "blocked": blocked,
            "advisory": advisory,
            "resumed": resumed,
            "feature_scores": plan.get("feature_scores", []),
            "handoff": plan.get("handoff", {}),
            "handoff_inconsistencies": plan.get("handoff_inconsistencies", []),
            "stop_reason": stop_reason,
        }
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE research_campaigns SET status = 'COMPLETED', "
                "summary_json = ?, completed_at = ?, stop_reason = ?, "
                "updated_at = ? WHERE campaign_id = ?",
                (_dump(summary), _now(), stop_reason, _now(), campaign_id),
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
            "resumed": resumed,
            "summary": summary,
            "decisions": self.decisions(campaign_id),
            "stop_reason": stop_reason,
        }
