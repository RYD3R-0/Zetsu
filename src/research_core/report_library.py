"""Local Report Intelligence Library and reference research.

References are locally supplied methodology notes and synthetic lessons. This is
not a scraper and makes no external request. Ranking is deterministic token
overlap plus a vulnerability-class bonus and a quality-weighted tiebreak.
"""
from __future__ import annotations

import re

from research_core.store import Store

_TOKEN = re.compile(r"[a-z0-9]+")


class ReportIntelligence:
    def __init__(self, store: Store):
        self.store = store

    def add_reference(
        self,
        *,
        title: str,
        vulnerability_class: str,
        summary: str,
        lessons: str,
        source: str,
        quality_score: float,
    ) -> dict[str, object]:
        return self.store.add_report_reference(
            title=title,
            vulnerability_class=vulnerability_class,
            summary=summary,
            lessons=lessons,
            source=source,
            quality_score=quality_score,
        )

    @staticmethod
    def _tokens(text: str) -> set[str]:
        return set(_TOKEN.findall(text.lower()))

    def search(
        self,
        *,
        vulnerability_class: str,
        query: str = "",
        limit: int = 5,
    ) -> list[dict[str, object]]:
        if limit <= 0:
            raise ValueError("Reference limit must be positive")
        tokens = self._tokens(query)
        scored: list[tuple[float, dict[str, object]]] = []
        for reference in self.store.list_report_references():
            score = float(reference["quality_score"]) * 0.25
            if str(reference["vulnerability_class"]).upper() == vulnerability_class.upper():
                score += 0.5
            document_tokens = self._tokens(
                f"{reference['title']} {reference['summary']} {reference['lessons']}"
            )
            if tokens:
                score += 0.75 * (len(tokens & document_tokens) / len(tokens))
            if score <= 0:
                continue
            scored.append(
                (
                    round(score, 4),
                    {
                        "reference_id": reference["reference_id"],
                        "title": reference["title"],
                        "vulnerability_class": reference["vulnerability_class"],
                        "summary": reference["summary"],
                        "lessons": reference["lessons"],
                        "source": reference["source"],
                        "quality_score": reference["quality_score"],
                        "score": round(score, 4),
                    },
                )
            )
        scored.sort(key=lambda item: (-item[0], str(item[1]["reference_id"])))
        return [item for _, item in scored[:limit]]

    def brief(self, *, vulnerability_class: str, query: str = "") -> dict[str, object]:
        references = self.search(
            vulnerability_class=vulnerability_class, query=query, limit=3
        )
        return {
            "vulnerability_class": vulnerability_class,
            "references": references,
            "used": bool(references),
            "note": "Local library references; verify applicability before reuse.",
        }
