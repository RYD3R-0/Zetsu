"""Evidence-based learning and report outcome intelligence (local only)."""
from __future__ import annotations

from research_core.store import Store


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
