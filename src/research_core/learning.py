"""Evidence-based learning and report outcome intelligence (local only)."""
from __future__ import annotations

from dataclasses import dataclass

from research_core.store import Store


@dataclass(frozen=True)
class LearningPolicy:
    fresh_days: int = 7
    stale_days: int = 30
    accepted_boost: float = 0.05
    max_accepted_boost: float = 0.2
    rejected_penalty: float = 0.1
    max_rejected_penalty: float = 0.3

    def __post_init__(self) -> None:
        if self.fresh_days < 0 or self.stale_days < self.fresh_days:
            raise ValueError("Invalid learning freshness thresholds")
        if min(
            self.accepted_boost,
            self.max_accepted_boost,
            self.rejected_penalty,
            self.max_rejected_penalty,
        ) < 0:
            raise ValueError("Learning feedback weights must be non-negative")


class LearningSystem:
    LAYERS = {"INVESTIGATION", "TARGET", "PATTERN", "LESSONS"}

    def __init__(self, store: Store):
        self.store = store

    def record(
        self,
        *,
        layer: str,
        title: str,
        body: str,
        provenance: str,
        applicability: str,
        confidence: str,
        engagement_id: str | None = None,
    ) -> dict[str, object]:
        if layer not in self.LAYERS:
            raise ValueError("Unknown learning layer")
        if not provenance.strip():
            raise ValueError("Knowledge requires provenance")
        if layer == "TARGET" and engagement_id is None:
            raise ValueError("Target Memory must remain Engagement-scoped")
        return self.store.create_knowledge_item(
            engagement_id,
            layer=layer,
            title=title,
            body=body,
            provenance=provenance,
            applicability=applicability,
            confidence=confidence,
        )

    def record_verified_finding(
        self,
        *,
        engagement_id: str,
        finding_id: str,
        evidence_ids: list[str],
        impact: str,
    ) -> dict[str, object]:
        return self.record(
            layer="TARGET",
            title=f"Verified mock finding {finding_id}",
            body=impact,
            provenance=f"finding:{finding_id};evidence:{','.join(evidence_ids)}",
            applicability="This Engagement's deterministic mock fixture only.",
            confidence="HIGH",
            engagement_id=engagement_id,
        )

    def retrieve(
        self,
        engagement_id: str,
        query: str,
        *,
        layer: str | None = None,
    ) -> list[dict[str, object]]:
        if layer is not None and layer not in self.LAYERS:
            raise ValueError("Unknown learning layer")
        needle = query.strip().lower()
        if not needle:
            raise ValueError("Knowledge search query is required")
        results: list[dict[str, object]] = []
        candidates = self.store.list_knowledge_items(engagement_id)
        candidates += self.store.list_global_knowledge()
        for item in candidates:
            if layer is not None and item["layer"] != layer:
                continue
            haystack = f"{item['title']}\n{item['body']}".lower()
            if needle not in haystack:
                continue
            results.append(
                {
                    "knowledge_id": item["knowledge_id"],
                    "layer": item["layer"],
                    "title": item["title"],
                    "body": item["body"],
                    "provenance": item["provenance"],
                    "applicability": item["applicability"],
                    "confidence": item["confidence"],
                }
            )
        return results

    def update(
        self,
        knowledge_id: str,
        *,
        title: str | None = None,
        body: str | None = None,
        confidence: str | None = None,
        reason: str,
    ) -> dict[str, object]:
        return self.store.update_knowledge_item(
            knowledge_id,
            title=title,
            body=body,
            confidence=confidence,
            change_reason=reason,
        )

    def rollback(
        self, knowledge_id: str, *, version: int, reason: str
    ) -> dict[str, object]:
        return self.store.rollback_knowledge(
            knowledge_id, version=version, change_reason=reason
        )

    def record_contradiction(
        self,
        engagement_id: str,
        *,
        knowledge_id_a: str,
        knowledge_id_b: str,
        description: str,
    ) -> dict[str, object]:
        return self.store.record_contradiction(
            engagement_id,
            knowledge_id_a=knowledge_id_a,
            knowledge_id_b=knowledge_id_b,
            description=description,
        )


class LearningAdvisor:
    """Explainable local recommendations over the four memory layers."""

    def __init__(
        self,
        store: Store,
        learning: "LearningSystem",
        outcomes: "ReportOutcomeIntelligence",
        policy: LearningPolicy | None = None,
    ):
        self.store = store
        self.learning = learning
        self.outcomes = outcomes
        self.policy = policy or LearningPolicy()

    @staticmethod
    def _tokens(text: str) -> set[str]:
        import re

        return set(re.findall(r"[a-z0-9]+", text.lower()))

    def recommend(
        self,
        engagement_id: str,
        query: str,
        *,
        limit: int = 5,
    ) -> dict[str, object]:
        if limit <= 0:
            raise ValueError("Recommendation limit must be positive")
        if not query.strip():
            raise ValueError("Recommendation query is required")
        query_tokens = self._tokens(query)
        candidates = self.store.list_knowledge_items(engagement_id)
        candidates += self.store.list_global_knowledge()
        scored = []
        for item in candidates:
            document_tokens = self._tokens(
                f"{item['title']} {item['body']} {item['applicability']}"
            )
            overlap = query_tokens & document_tokens
            if not overlap and str(item["layer"]) not in {"LESSONS", "PATTERN"}:
                continue
            confidence_weight = {"HIGH": 1.0, "MEDIUM": 0.7, "LOW": 0.4}.get(
                str(item["confidence"]), 0.4
            )
            feedback = self.store.list_knowledge_feedback(
                str(item["knowledge_id"])
            )
            accepted = sum(1 for entry in feedback if entry["decision"] == "ACCEPTED")
            rejected = sum(1 for entry in feedback if entry["decision"] == "REJECTED")
            feedback_delta = min(
                self.policy.max_accepted_boost,
                accepted * self.policy.accepted_boost,
            ) - min(
                self.policy.max_rejected_penalty,
                rejected * self.policy.rejected_penalty,
            )
            calibrated = max(0.0, min(1.0, confidence_weight + feedback_delta))
            created = __import__("datetime").datetime.fromisoformat(
                str(item["created_at"])
            )
            if created.tzinfo is None:
                created = created.replace(
                    tzinfo=__import__("datetime").timezone.utc
                )
            age_days = (
                __import__("datetime").datetime.now(
                    __import__("datetime").timezone.utc
                )
                - created
            ).days
            freshness = (
                "FRESH"
                if age_days <= self.policy.fresh_days
                else "STALE"
                if age_days <= self.policy.stale_days
                else "HISTORICAL"
            )
            score = calibrated * 0.5 + (
                len(overlap) / len(query_tokens) if query_tokens else 0.0
            ) * 0.5
            scope = "TARGET" if item["engagement_id"] is not None else "GLOBAL"
            if scope == "GLOBAL" and item["layer"] != "PATTERN":
                continue
            scored.append(
                (
                    round(score, 4),
                    {
                        "knowledge_id": item["knowledge_id"],
                        "title": item["title"],
                        "layer": item["layer"],
                        "scope": scope,
                        "confidence": item["confidence"],
                        "provenance": item["provenance"],
                        "applicability": item["applicability"],
                        "matched_terms": sorted(overlap),
                        "accepted_feedback": accepted,
                        "rejected_feedback": rejected,
                        "calibrated_confidence": round(calibrated, 4),
                        "freshness": freshness,
                        "reason": (
                            f"{scope} {item['layer']} knowledge matched "
                            f"{len(overlap)} query term(s); confidence "
                            f"{item['confidence']} calibrated to "
                            f"{calibrated:.2f} with {accepted} accepted/"
                            f"{rejected} rejected feedback; freshness {freshness}."
                        ),
                    },
                )
            )
        scored.sort(key=lambda pair: (-pair[0], str(pair[1]["knowledge_id"])))
        pattern = self.outcomes.analyze_patterns(engagement_id)
        advice = []
        for category, count in pattern["category_counts"].items():
            advice.append(
                {
                    "category": category,
                    "count": count,
                    "reason": (
                        f"Observed {count} local outcome(s) in {category}; "
                        "review methodology adjustments before the next test."
                    ),
                }
            )
        return {
            "engagement_id": engagement_id,
            "query": query,
            "recommendations": [item for _, item in scored[:limit]],
            "outcome_advice": advice,
            "note": "Local deterministic recommendations; no external model call.",
        }

    def build_context(
        self,
        engagement_id: str,
        *,
        investigation_id: str | None = None,
        hypothesis_id: str | None = None,
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        sources: list[str] = []
        terms: list[str] = []
        context: dict[str, object] = {
            "engagement_id": engagement_id,
            "investigation_id": investigation_id,
            "hypothesis_id": hypothesis_id,
            "feature_id": None,
            "sources": sources,
        }
        investigation = None
        if hypothesis_id is not None:
            hypothesis = self.store.get_hypothesis(hypothesis_id)
            if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
                raise PermissionError("Hypothesis is not in this Engagement")
            investigation = self.store.get_feature_investigation(
                str(hypothesis["investigation_id"])
            )
            context["hypothesis_id"] = hypothesis_id
            context["investigation_id"] = str(hypothesis["investigation_id"])
            terms.extend([str(hypothesis["title"]), str(hypothesis["claim"])])
            sources.append("hypothesis")
            for finding in self.store.list_findings(engagement_id):
                if finding["hypothesis_id"] == hypothesis_id:
                    terms.extend(
                        [
                            str(finding["vulnerability_class"]),
                            str(finding["impact"]),
                        ]
                    )
                    sources.append("finding")
        elif investigation_id is not None:
            investigation = self.store.get_feature_investigation(investigation_id)
            if (
                investigation is None
                or investigation["engagement_id"] != engagement_id
            ):
                raise PermissionError(
                    "Investigation is not in this Engagement"
                )
        else:
            return {
                **context,
                "query": "authorization tenant evidence access control",
                "sources": ["default"],
                "note": "No investigation or hypothesis context was supplied.",
            }

        if investigation is not None:
            context["investigation_id"] = str(investigation["investigation_id"])
            context["feature_id"] = str(investigation["feature_id"])
            sources.append("investigation")
            feature = self.store.get_feature(str(investigation["feature_id"]))
            if feature is not None:
                sources.append("feature")
                terms.extend([str(feature["name"]), str(feature["description"])])
            model = __import__("json").loads(
                str(investigation["feature_model_json"])
            )
            for endpoint in model.get("endpoints", []) if isinstance(model, dict) else []:
                if isinstance(endpoint, dict):
                    terms.append(str(endpoint.get("path_template", "")))
                    terms.append(str(endpoint.get("function_class", "")))
                    terms.extend(str(item) for item in endpoint.get("methods", []))
            terms.extend(str(item) for item in model.get("assumptions", []))
            terms.extend(str(item) for item in model.get("trust_boundaries", []))
            for hypothesis in self.store.list_hypotheses(engagement_id):
                if hypothesis["investigation_id"] == investigation["investigation_id"]:
                    terms.extend(
                        [str(hypothesis["title"]), str(hypothesis["claim"])]
                    )
            if "hypothesis" not in sources:
                sources.append("hypotheses")
        unique_terms = []
        for term in terms:
            normalized = " ".join(str(term).split())
            if normalized and normalized.lower() not in {
                item.lower() for item in unique_terms
            }:
                unique_terms.append(normalized)
        query = " ".join(unique_terms)[:2000]
        return {
            **context,
            "query": query or "authorization tenant evidence access control",
            "sources": sources,
            "note": "Context is derived only from persisted local records.",
        }

    def contextual_recommend(
        self,
        engagement_id: str,
        *,
        investigation_id: str | None = None,
        hypothesis_id: str | None = None,
        limit: int = 5,
    ) -> dict[str, object]:
        context = self.build_context(
            engagement_id,
            investigation_id=investigation_id,
            hypothesis_id=hypothesis_id,
        )
        result = self.recommend(engagement_id, str(context["query"]), limit=limit)
        return {**result, "context": context}

    def record_feedback(
        self,
        engagement_id: str,
        *,
        knowledge_id: str,
        decision: str,
        reason: str,
        investigation_id: str | None = None,
        hypothesis_id: str | None = None,
        context_query: str | None = None,
    ) -> dict[str, object]:
        if investigation_id is not None or hypothesis_id is not None:
            context = self.build_context(
                engagement_id,
                investigation_id=investigation_id,
                hypothesis_id=hypothesis_id,
            )
            investigation_id = context.get("investigation_id")
            hypothesis_id = context.get("hypothesis_id")
            context_query = str(context.get("query", ""))
        return self.store.record_knowledge_feedback(
            knowledge_id,
            engagement_id=engagement_id,
            decision=decision,
            reason=reason,
            investigation_id=investigation_id,
            hypothesis_id=hypothesis_id,
            context_query=context_query,
        )

    def feedback_impact(
        self,
        knowledge_id: str,
        *,
        decision: str,
    ) -> dict[str, object]:
        if decision not in {"ACCEPTED", "REJECTED"}:
            raise ValueError("Knowledge feedback decision must be ACCEPTED or REJECTED")
        item = self.store.get_knowledge_item(knowledge_id)
        if item is None:
            raise KeyError("Knowledge item does not exist")
        feedback = self.store.list_knowledge_feedback(knowledge_id)
        accepted = sum(1 for entry in feedback if entry["decision"] == "ACCEPTED")
        rejected = sum(1 for entry in feedback if entry["decision"] == "REJECTED")
        base = {"HIGH": 1.0, "MEDIUM": 0.7, "LOW": 0.4}.get(
            str(item["confidence"]), 0.4
        )
        current_delta = min(
            self.policy.max_accepted_boost,
            accepted * self.policy.accepted_boost,
        ) - min(
            self.policy.max_rejected_penalty,
            rejected * self.policy.rejected_penalty,
        )
        next_accepted = accepted + (1 if decision == "ACCEPTED" else 0)
        next_rejected = rejected + (1 if decision == "REJECTED" else 0)
        next_delta = min(
            self.policy.max_accepted_boost,
            next_accepted * self.policy.accepted_boost,
        ) - min(
            self.policy.max_rejected_penalty,
            next_rejected * self.policy.rejected_penalty,
        )
        return {
            "knowledge_id": knowledge_id,
            "decision": decision,
            "current_calibrated": round(
                max(0.0, min(1.0, base + current_delta)), 4
            ),
            "projected_calibrated": round(
                max(0.0, min(1.0, base + next_delta)), 4
            ),
            "current_delta": round(current_delta, 4),
            "projected_delta": round(next_delta, 4),
            "accepted_feedback": accepted,
            "rejected_feedback": rejected,
            "projected_accepted_feedback": next_accepted,
            "projected_rejected_feedback": next_rejected,
            "policy": {
                "accepted_boost": self.policy.accepted_boost,
                "rejected_penalty": self.policy.rejected_penalty,
                "max_accepted_boost": self.policy.max_accepted_boost,
                "max_rejected_penalty": self.policy.max_rejected_penalty,
            },
            "note": "Projection only; no feedback is written by this calculation.",
        }

    def feedback_history(self, knowledge_id: str) -> list[dict[str, object]]:
        return self.store.list_knowledge_feedback(knowledge_id)

    def _freshness(self, created_at: str) -> tuple[str, int]:
        import datetime

        created = datetime.datetime.fromisoformat(str(created_at))
        if created.tzinfo is None:
            created = created.replace(tzinfo=datetime.timezone.utc)
        age_days = (datetime.datetime.now(datetime.timezone.utc) - created).days
        freshness = (
            "FRESH"
            if age_days <= self.policy.fresh_days
            else "STALE"
            if age_days <= self.policy.stale_days
            else "HISTORICAL"
        )
        return freshness, age_days

    def explain(self, knowledge_id: str) -> dict[str, object]:
        item = self.store.get_knowledge_item(knowledge_id)
        if item is None:
            raise KeyError("Knowledge item does not exist")
        feedback = self.store.list_knowledge_feedback(knowledge_id)
        accepted = sum(1 for entry in feedback if entry["decision"] == "ACCEPTED")
        rejected = sum(1 for entry in feedback if entry["decision"] == "REJECTED")
        base = {"HIGH": 1.0, "MEDIUM": 0.7, "LOW": 0.4}.get(
            str(item["confidence"]), 0.4
        )
        delta = min(
            self.policy.max_accepted_boost,
            accepted * self.policy.accepted_boost,
        ) - min(
            self.policy.max_rejected_penalty,
            rejected * self.policy.rejected_penalty,
        )
        calibrated = max(0.0, min(1.0, base + delta))
        freshness, age_days = self._freshness(str(item["created_at"]))
        return {
            "knowledge_id": knowledge_id,
            "layer": item["layer"],
            "scope": "TARGET" if item["engagement_id"] is not None else "GLOBAL",
            "title": item["title"],
            "confidence": item["confidence"],
            "calibrated_confidence": round(calibrated, 4),
            "confidence_delta": round(delta, 4),
            "provenance": item["provenance"],
            "applicability": item["applicability"],
            "created_at": item["created_at"],
            "freshness": freshness,
            "age_days": age_days,
            "accepted_feedback": accepted,
            "rejected_feedback": rejected,
            "feedback": feedback,
            "feedback_history": feedback,
            "policy": {
                "fresh_days": self.policy.fresh_days,
                "stale_days": self.policy.stale_days,
                "accepted_boost": self.policy.accepted_boost,
                "rejected_penalty": self.policy.rejected_penalty,
                "max_accepted_boost": self.policy.max_accepted_boost,
                "max_rejected_penalty": self.policy.max_rejected_penalty,
            },
            "reason": (
                f"{item['layer']} knowledge with {item['confidence']} confidence "
                f"calibrated to {calibrated:.2f} using {accepted} accepted and "
                f"{rejected} rejected feedback decisions; freshness {freshness} "
                f"({age_days} days old)."
            ),
            "note": "Recommendation provenance is the recorded source, not inferred authority.",
        }


class ReportOutcomeIntelligence:
    _CATEGORY_KEYWORDS = (
        ("DUPLICATE", ("duplicate", "already reported")),
        ("INSUFFICIENT_POC", ("insufficient proof", "insufficient poc", "poc is insufficient")),
        ("MISSING_REPRODUCTION", ("missing reproduction", "reproduction steps")),
        ("REPRODUCIBILITY_FAILURE", ("reproduc",)),
        ("WEAK_IMPACT", ("weak impact", "impact is not", "unsupported impact")),
        ("OUT_OF_SCOPE", ("out of scope", "oos", "not in scope")),
        ("NOT_APPLICABLE", ("not applicable", "n/a")),
        ("SEVERITY_DISAGREEMENT", ("severity",)),
        ("MISSING_PRECONDITIONS", ("precondition",)),
        ("UNSUPPORTED_CLAIMS", ("unsupported claim",)),
        ("PROGRAM_REQUIREMENT_FAILURE", ("program requirement", "required header")),
    )

    def __init__(self, store: Store, learning: LearningSystem):
        self.store = store
        self.learning = learning

    @classmethod
    def classify(cls, triager_message: str) -> list[str]:
        text = triager_message.lower()
        categories = [
            category
            for category, keywords in cls._CATEGORY_KEYWORDS
            if any(keyword in text for keyword in keywords)
        ]
        return categories or ["UNCATEGORIZED"]

    def record_outcome(
        self,
        report_id: str,
        *,
        status: str,
        triager_message: str,
        analysis: str,
    ) -> dict[str, object]:
        report = self.store.get_report(report_id)
        if report is None:
            raise KeyError("Report does not exist")
        categories = self.classify(triager_message)
        outcome = self.store.create_report_outcome(
            report_id,
            status=status,
            triager_message=triager_message,
            analysis=f"{analysis}\nCategories: {', '.join(categories)}",
        )
        self.learning.record(
            layer="LESSONS",
            title=f"Report outcome: {status}",
            body=f"{analysis}\nCategories: {', '.join(categories)}",
            provenance=f"report:{report_id};outcome:{outcome['outcome_id']}",
            applicability="Program-specific observation; do not generalize without evidence.",
            confidence="MEDIUM",
            engagement_id=str(report["engagement_id"]),
        )
        outcome["categories"] = categories
        return outcome

    def apply_methodology_feedback(
        self,
        engagement_id: str,
    ) -> dict[str, object]:
        pattern = self.analyze_patterns(engagement_id)
        adjustments = {
            "DUPLICATE": "Search existing reports and prior target knowledge before testing.",
            "OUT_OF_SCOPE": "Re-check scope and exclusions before every operation.",
            "NOT_APPLICABLE": "Confirm the affected product and program applicability first.",
            "INSUFFICIENT_POC": "Capture a minimal reproducible PoC with baseline comparison.",
            "MISSING_REPRODUCTION": "Record exact prerequisites and reproduction steps.",
            "WEAK_IMPACT": "Tie the claim to a demonstrated security consequence.",
            "PROGRAM_REQUIREMENT_FAILURE": "Verify program-mandated headers and test rules first.",
        }
        existing_titles = {
            str(item["title"])
            for item in self.store.list_knowledge_items(engagement_id)
        }
        applied: list[str] = []
        for category, count in pattern["category_counts"].items():
            advice = adjustments.get(
                category,
                "Review the triager feedback and update the test checklist.",
            )
            title = f"Methodology adjustment: {category}"
            if title in existing_titles:
                continue
            record = self.learning.record(
                layer="LESSONS",
                title=title,
                body=f"{advice} Observed {count} local mock outcome(s).",
                provenance=f"methodology-feedback:{category}:{count}",
                applicability="Engagement-scoped methodology adjustment.",
                confidence="MEDIUM" if count >= 2 else "LOW",
                engagement_id=engagement_id,
            )
            applied.append(str(record["knowledge_id"]))
            existing_titles.add(title)
        return {
            "engagement_id": engagement_id,
            "outcome_count": pattern["outcome_count"],
            "category_counts": pattern["category_counts"],
            "knowledge_ids": applied,
            "applied": len(applied),
        }

    def analyze_patterns(self, engagement_id: str) -> dict[str, object]:
        outcomes = []
        for report in self.store.list_reports(engagement_id):
            outcomes.extend(self.store.list_report_outcomes(str(report["report_id"])))
        counts: dict[str, int] = {}
        for outcome in outcomes:
            for category in self.classify(str(outcome["triager_message"])):
                counts[category] = counts.get(category, 0) + 1
        return {
            "engagement_id": engagement_id,
            "outcome_count": len(outcomes),
            "category_counts": dict(
                sorted(counts.items(), key=lambda item: (-item[1], item[0]))
            ),
            "note": (
                "Deterministic keyword categorization of local mock outcomes; "
                "not a generalized methodology rule."
            ),
        }
